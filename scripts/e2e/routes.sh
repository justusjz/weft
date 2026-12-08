#!/bin/sh
# End-to-end test of external routes: two sites, each with a gateway node
# (A, B) and a host behind it (HA in 10.1.0.0/16 behind A, HB in
# 10.2.0.0/16 behind B). The hosts don't run Weft: they reach each other
# through the gateways, which route the other site's network through their
# tunnel and serve their own (named in their firewall rules). Then A's
# route goes away on reload, and comes back. Needs no root, only user
# namespaces:
#
#   cargo build --release
#   unshare -Urn scripts/e2e/routes.sh target/release/weft [THREADS] [SECONDS]
#
# This shell's network namespace is A; B, HA and HB are child namespaces.
set -e
BIN=$(realpath "$1"); THREADS=${2:-1}; SECS=${3:-3}
DIR=$(dirname "$(realpath "$0")")
WORK=$(mktemp -d)
cd "$WORK"
"$BIN" ca --unencrypted --name "e2e CA" >/dev/null 2>&1
"$BIN" keygen --out a >/dev/null 2>&1
"$BIN" sign --ca-key ca.key --valid-for 1d --public-key a.pub --name a --addresses fd00::1/64 --groups test >/dev/null 2>&1
"$BIN" keygen --out b >/dev/null 2>&1
"$BIN" sign --ca-key ca.key --valid-for 1d --public-key b.pub --name b --addresses fd00::2/64 --groups test >/dev/null 2>&1
for n in a b; do
  if [ $n = a ]; then
    peer=fd00::2; peer_ip=10.9.0.2; ours=10.1.0.0/16; theirs=10.2.0.0/16
  else
    peer=fd00::1; peer_ip=10.9.0.1; ours=10.2.0.0/16; theirs=10.1.0.0/16
  fi
  cat > $n.toml <<CONF
listen = "[::]:4242"
certificate = "$WORK/$n.crt"
key = "$WORK/$n.key"
ca = ["$WORK/ca.crt"]
threads = $THREADS
# no CAP_IPC_LOCK in the user namespace, and too little memlock limit
lock_memory = false
local_api = "$WORK/$n.sock"

[hosts]
"$peer" = ["$peer_ip:4242"]

[[routes]]
prefix = "$theirs"
via = "$peer"

# the other site may reach everything in ours, and ours everything there:
# naming our network in local_cidrs makes us serve it
[[inbound]]
proto = "any"
local_cidrs = ["$ours"]

[[outbound]]
proto = "any"
local_cidrs = ["$ours"]
CONF
done

child() { unshare -n sleep 1000 & }
child; BPID=$!
child; HAPID=$!
child; HBPID=$!
sleep 0.2
inb() { nsenter -t $BPID -n -- "$@"; }
inha() { nsenter -t $HAPID -n -- "$@"; }
inhb() { nsenter -t $HBPID -n -- "$@"; }
ip link set lo up
# the underlay between the gateways
ip link add va type veth peer name vb
ip link set vb netns $BPID
ip addr add 10.9.0.1/24 dev va; ip link set va up
inb ip addr add 10.9.0.2/24 dev vb; inb ip link set vb up; inb ip link set lo up
# each site's network
ip link add a-lan type veth peer name lan
ip link set lan netns $HAPID
ip addr add 10.1.0.1/16 dev a-lan; ip link set a-lan up
inha ip addr add 10.1.0.5/16 dev lan; inha ip link set lan up; inha ip link set lo up
inha ip route add default via 10.1.0.1
inb ip link add b-lan type veth peer name lan
inb ip link set lan netns $HBPID
inb ip addr add 10.2.0.1/16 dev b-lan; inb ip link set b-lan up
inhb ip addr add 10.2.0.7/16 dev lan; inhb ip link set lan up; inhb ip link set lo up
inhb ip route add default via 10.2.0.1
# the gateways forward between their site and the tunnel
sysctl -qw net.ipv4.ip_forward=1
inb sysctl -qw net.ipv4.ip_forward=1

"$BIN" run --config a.toml 2>a.log &
A=$!
inb "$BIN" run --config b.toml 2>b.log &
B=$!
sleep 1
echo "--- routes on A"
ip route show dev tun0
# the first ping triggers the handshake between the gateways
inha ping -4 -c 5 -i 0.2 10.2.0.7 | tail -2
inhb python3 -I "$DIR/tput.py" server 5001 &
S=$!
sleep 0.5
inha python3 -I "$DIR/tput.py" client 10.2.0.7 5001 "$SECS"
# gateway A itself: Linux picks the source address of its route out, here
# the underlay address, which B doesn't accept from A; from its address in
# the network it serves, it gets through
echo "--- from gateway A, from its underlay address (expected to fail)"
ping -4 -c 2 -i 0.2 -W 1 10.2.0.7 | grep "packet loss" || true
echo "--- from gateway A, from its address in 10.1.0.0/16"
ping -4 -c 2 -i 0.2 -W 1 -I 10.1.0.1 10.2.0.7 | grep "packet loss" || true
# reloaded without the route: gone from the device, and the hosts can't
# reach each other; then with it again
cp a.toml with-route.toml
sed '/^\[\[routes\]\]/,/^via/d' with-route.toml > a.toml
echo "--- A reloaded without the route"; "$BIN" reload --config a.toml
echo "routes on A: $(ip route show dev tun0 | grep -c 10.2.0.0/16) to 10.2.0.0/16"
inha ping -4 -c 2 -i 0.2 -W 1 10.2.0.7 | grep "packet loss" || true
cp with-route.toml a.toml
echo "--- A reloaded with the route again"; "$BIN" reload --config a.toml
echo "routes on A: $(ip route show dev tun0 | grep -c 10.2.0.0/16) to 10.2.0.0/16"
inha ping -4 -c 2 -i 0.2 -W 1 10.2.0.7 | grep "packet loss" || true
sleep 0.5
# the bracket keeps these patterns from matching the shell running them
kill $S $A $B 2>/dev/null || true
pkill -f "[t]put.py server" || true
pkill -f "[w]eft run --config" || true
kill $BPID $HAPID $HBPID 2>/dev/null || true
wait 2>/dev/null || true
echo "--- a.log"; cat a.log; echo "--- b.log"; cat b.log
