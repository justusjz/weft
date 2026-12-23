#!/bin/sh
# End-to-end test of connections within a local network: a lighthouse L in
# this shell's network namespace ("the internet"), and nodes A and B behind
# one router R (with nftables masquerading, and without hairpinning: packets
# from the LAN to R's public address get nowhere), whose bridge is the LAN.
# So A and B only reach each other at the addresses they find on their
# interfaces and report to L. Then A gets another address, and B turns
# local discovery off. Needs no root, only user namespaces:
#
#   cargo build --release
#   unshare -Urn scripts/e2e/lan.sh target/release/weft
set -e
BIN=$(realpath "$1")
WORK=$(mktemp -d)
cd "$WORK"
"$BIN" ca --unencrypted --name "e2e CA" >/dev/null
i=0
for n in l a b; do
  i=$((i + 1))
  "$BIN" keygen --out $n >/dev/null
  "$BIN" sign --ca-key ca.key --valid-for 1d --public-key $n.pub --name $n --addresses 10.77.0.$i/24 --groups test >/dev/null
  cat > $n.toml <<CONF
listen = "0.0.0.0:4242"
certificate = "$WORK/$n.crt"
key = "$WORK/$n.key"
ca = ["$WORK/ca.crt"]
# no CAP_IPC_LOCK in the user namespace, and too little memlock limit
lock_memory = false
local_api = "$WORK/$n.sock"
report_interval = 2
CONF
done
sed -i 's/^report_interval.*/am_lighthouse = true/' l.toml
for n in a b; do
  cat >> $n.toml <<CONF
lighthouses = ["10.77.0.1"]
[hosts]
"10.77.0.1" = ["10.9.0.1:4242"]
[[inbound]]
proto = "icmp"
CONF
done

PIDS=
ns() { unshare -n sleep 1000 >/dev/null 2>&1 & NS=$!; PIDS="$PIDS $NS"; }
cleanup() {
  kill $PIDS 2>/dev/null || true
  wait 2>/dev/null || true
  for n in l a b; do echo "--- $n.log"; cat "$WORK/$n.log" 2>/dev/null || true; done
}
trap cleanup EXIT
ns; R=$NS; ns; A=$NS; ns; B=$NS
sleep 0.2
inns() { pid=$1; shift; nsenter -t "$pid" -n -- "$@"; }
# the internet: L at 10.9.0.1. It sees A and B at R's address: a public one,
# as their being in the same place depends on that
ip link set lo up
echo 1 > /proc/sys/net/ipv4/ip_forward
ip link add l-r type veth peer name r-wan; ip link set r-wan netns $R
ip addr add 10.9.0.1/32 dev lo
ip addr add 203.0.113.1/24 dev l-r; ip link set l-r up
inns $R ip link set lo up
inns $R ip addr add 203.0.113.2/24 dev r-wan; inns $R ip link set r-wan up
inns $R ip route add default via 203.0.113.1
inns $R sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
inns $R ip link add lan type bridge
inns $R ip addr add 192.168.1.1/24 dev lan; inns $R ip link set lan up
inns $R nft add table ip nat
inns $R nft add chain ip nat post '{ type nat hook postrouting priority 100; }'
inns $R nft add rule ip nat post oifname r-wan masquerade
inns $R nft add chain ip nat pre '{ type filter hook prerouting priority -300; }'
inns $R nft add rule ip nat pre iifname lan ip daddr 203.0.113.2 drop
i=1
for side in a b; do
  i=$((i + 1))
  if [ $side = a ]; then N=$A; else N=$B; fi
  ip link add r-$side type veth peer name $side-eth
  ip link set r-$side netns $R; ip link set $side-eth netns $N
  inns $R ip link set r-$side master lan; inns $R ip link set r-$side up
  inns $N ip link set lo up
  inns $N ip addr add 192.168.1.$i/24 dev $side-eth; inns $N ip link set $side-eth up
  inns $N ip route add default via 192.168.1.1
  # what Docker leaves on every host: not to be reported
  inns $N ip link add docker0 type veth peer name docker-peer
  inns $N ip addr add 172.17.0.1/16 dev docker0
  inns $N ip link set docker0 up; inns $N ip link set docker-peer up
done

# not with `inns`: $! would be the function's shell, not the node
"$BIN" run --config l.toml 2>l.log & PIDS="$PIDS $!"
nsenter -t $A -n -- "$BIN" run --config a.toml 2>a.log & PIDS="$PIDS $!"
nsenter -t $B -n -- "$BIN" run --config b.toml 2>b.log & PIDS="$PIDS $!"

fail() { echo "FAILED: $*"; exit 1; }
# wait until COMMAND's output has TEXT
expect() {
  text=$1; shift
  for _ in $(seq 60); do
    "$@" >out 2>&1 || true
    if grep -qF -- "$text" out; then return; fi
    sleep 0.25
  done
  cat out; fail "no \"$text\""
}
status() { "$BIN" status --config "$1.toml"; }

expect "192.168.1.2:4242" status a
expect "192.168.1.3:4242" status b
if grep -F 172.17. out; then fail "reports Docker's address"; fi
sleep 2.5 # the lighthouse has both Reports
inns $A ping -c 5 -i 0.2 -W 2 10.77.0.3 | tail -2
expect "192.168.1.3:4242" sh -c "'$BIN' status --config a.toml | grep '^10.77.0.3'"
echo "connected within the LAN"

# A moves: B follows, and the tunnel goes on
inns $A ip addr add 192.168.1.77/24 dev a-eth
inns $A ip addr del 192.168.1.2/24 dev a-eth
# deleting the address may take the routes and the other one with it
inns $A ip addr replace 192.168.1.77/24 dev a-eth
inns $A ip route replace default via 192.168.1.1
expect "192.168.1.77:4242" status a
inns $A ping -c 10 -i 0.3 -W 2 10.77.0.3 | tail -2
inns $A ping -c 1 -W 5 10.77.0.3 >/dev/null || fail "no connection after the move"
expect "192.168.1.77:4242" sh -c "'$BIN' status --config b.toml | grep '^10.77.0.2'"
echo "followed A to its new address"

# turned off with a reload
printf '[local_discovery]\nenabled = false\n' >> b.toml
"$BIN" reload --config b.toml
status b >out
if grep '^advertised' out; then fail "still reports local addresses"; fi
echo "turned off"
echo "PASSED"
