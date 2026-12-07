#!/bin/sh
# End-to-end test of path MTU discovery: A and B, connected over IPv6
# through a router R whose link to B only carries 1400-byte packets (by
# default), less than the default TUN MTU of 1420 needs (1500). Run
# twice: once with R answering with Packet Too Big, once as a black hole
# that drops large packets silently. TCP must get through both ways
# either time. B's own interface has the small MTU, too, so B learns it
# from its socket (and A from R, or from probing). Needs no root, only
# user namespaces:
#
#   cargo build --release
#   unshare -Urn scripts/e2e/pmtu.sh target/release/weft [SECONDS] [B'S BINARY]
#
# With LINK_MTU=1280 (IPv6's minimum) in the environment, the link takes
# less than a tunnel needs to carry 1280-byte IPv6 packets (1360): they
# must get through in fragments of the tunnel.
#
# With another binary for B, an older version (a rolling upgrade), A's
# traffic to B must get through with Packet Too Big: A takes it from R even
# though B doesn't answer A's probes (and so A can't find a black hole
# towards B). B's own traffic has the older version's problems.
# This shell's network namespace is A; R and B are child namespaces.
set -e
BIN=$(realpath "$1"); SECS=${2:-3}; BIN_B=$(realpath "${3:-$1}")
LINK_MTU=${LINK_MTU:-1400}
DIR=$(dirname "$(realpath "$0")")
WORK=$(mktemp -d)
cd "$WORK"
"$BIN" ca --unencrypted --name "e2e CA" >/dev/null
"$BIN" keygen --out a >/dev/null
"$BIN" sign --ca-key ca.key --valid-for 1d --public-key a.pub --name a --addresses fd00::1/64 --groups test >/dev/null
"$BIN" keygen --out b >/dev/null
"$BIN" sign --ca-key ca.key --valid-for 1d --public-key b.pub --name b --addresses fd00::2/64 --groups test >/dev/null
for n in a b; do
  if [ $n = a ]; then peer=fd00::2; peer_addr="[2001:db8:2::1]:4242"; else peer=fd00::1; peer_addr="[2001:db8:1::1]:4242"; fi
  cat > $n.toml <<CONF
listen = "[::]:4242"
certificate = "$WORK/$n.crt"
key = "$WORK/$n.key"
ca = ["$WORK/ca.crt"]
# no CAP_IPC_LOCK in the user namespace, and too little memlock limit
lock_memory = false
local_api = "$WORK/$n.sock"
log_level = "debug"

[hosts]
"$peer" = ["$peer_addr"]

[[inbound]]
proto = "icmp"

[[inbound]]
proto = "tcp"
port = 5001
groups = ["test"]
CONF
done

ns() { unshare -n sleep 1000 >/dev/null 2>&1 & echo $!; }
R=$(ns); B=$(ns)
sleep 0.2
inns() { pid=$1; shift; nsenter -t "$pid" -n -- "$@"; }
ip link set lo up
inns $R ip link set lo up
inns $B ip link set lo up
ip link add va type veth peer name ra; ip link set ra netns $R
inns $B ip link add vb type veth peer name rb; inns $B ip link set rb netns $R
ip addr add 2001:db8:1::1/64 dev va nodad; ip link set va up
ip route add 2001:db8:2::/64 via 2001:db8:1::2
inns $R sh -c 'echo 1 > /proc/sys/net/ipv6/conf/all/forwarding'
inns $R ip addr add 2001:db8:1::2/64 dev ra nodad; inns $R ip link set ra up
inns $R ip link set rb mtu $LINK_MTU
inns $R ip addr add 2001:db8:2::2/64 dev rb nodad; inns $R ip link set rb up
inns $B ip link set vb mtu $LINK_MTU
inns $B ip addr add 2001:db8:2::1/64 dev vb nodad; inns $B ip link set vb up
inns $B ip route add 2001:db8:1::/64 via 2001:db8:2::2
# some latency, so that probes and data overlap realistically
tc qdisc add dev va root netem delay 5ms
inns $B tc qdisc add dev vb root netem delay 5ms

FAILED=0
for mode in ptb blackhole; do
  echo "=== $mode"
  if [ $mode = blackhole ]; then
    inns $R nft add table ip6 f
    inns $R nft add chain ip6 f out '{ type filter hook output priority 0; }'
    inns $R nft add rule ip6 f out icmpv6 type packet-too-big drop
  fi
  "$BIN" run --config a.toml 2>a-$mode.log &
  AP=$!
  inns $B "$BIN_B" run --config b.toml 2>b-$mode.log &
  BP=$!
  sleep 1
  ping -6 -c 3 -i 0.2 fd00::2 | tail -2
  python3 -I "$DIR/tput.py" server 5001 > a-server.log &
  SA=$!
  inns $B python3 -I "$DIR/tput.py" server 5001 > b-server.log &
  SB=$!
  sleep 0.5
  timeout $((SECS + 10)) python3 -I "$DIR/tput.py" client fd00::2 5001 "$SECS" || true
  inns $B timeout $((SECS + 10)) python3 -I "$DIR/tput.py" client fd00::1 5001 "$SECS" || true
  sleep 0.5
  cat a-server.log b-server.log
  # each server must have received something
  for f in a-server.log b-server.log; do
    if ! grep -q "server: .*(0\.[0-9]*[1-9][0-9]* GB\|server: .*([1-9]" $f; then
      if [ "$BIN" = "$BIN_B" ] || { [ $mode = ptb ] && [ $f = b-server.log ]; }; then
        echo "$f: nothing arrived"; FAILED=1
      fi
    fi
  done
  kill $SA $SB $AP $BP 2>/dev/null || true
  wait $SA $SB $AP $BP 2>/dev/null || true
  for n in a b; do
    echo "--- $n-$mode.log (path MTU)"
    grep -E "path MTU|too big|tunnel established" $n-$mode.log || true
  done
done
kill $R $B 2>/dev/null || true
wait 2>/dev/null || true
if [ $FAILED = 1 ]; then
  for f in a-ptb.log b-ptb.log a-blackhole.log b-blackhole.log; do echo "--- $f"; cat $f; done
  exit 1
fi
echo "path MTU: ok"
