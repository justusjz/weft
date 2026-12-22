#!/bin/sh
# End-to-end test of the gateway proxy (gateway_proxy): node A reaches a
# host H in 10.2.0.0/16 behind gateway B, which serves that network
# through Weft's own proxy. B doesn't forward (ip_forward stays off), and H
# has no route back to the overlay: only the proxy, whose connections come
# from B's own address in H's network, gets through. TCP, UDP and pings,
# with B in its sandbox (the parent opens the proxy's sockets). Needs no
# root, only user namespaces:
#
#   cargo build --release
#   unshare -Urn scripts/e2e/gateway-proxy.sh target/release/weft [SECONDS]
#
# This shell's network namespace is A; B and H are child namespaces.
set -e
BIN=$(realpath "$1"); SECS=${2:-3}
DIR=$(dirname "$(realpath "$0")")
WORK=$(mktemp -d)
cd "$WORK"
"$BIN" ca --unencrypted --name "e2e CA" >/dev/null 2>&1
"$BIN" keygen --out a >/dev/null 2>&1
"$BIN" sign --ca-key ca.key --valid-for 1d --public-key a.pub --name a --addresses fd00::1/64,10.42.0.1/24 --groups test >/dev/null 2>&1
"$BIN" keygen --out b >/dev/null 2>&1
"$BIN" sign --ca-key ca.key --valid-for 1d --public-key b.pub --name b --addresses fd00::2/64,10.42.0.2/24 --groups test >/dev/null 2>&1
common() {
  cat <<CONF
listen = "[::]:4242"
certificate = "$WORK/$1.crt"
key = "$WORK/$1.key"
ca = ["$WORK/ca.crt"]
# no CAP_IPC_LOCK in the user namespace, and too little memlock limit
lock_memory = false
local_api = "$WORK/$1.sock"
CONF
}
{ common a; cat <<CONF

[hosts]
"fd00::2" = ["10.9.0.2:4242"]

[[routes]]
prefix = "10.2.0.0/16"
via = "fd00::2"
CONF
} > a.toml
{ common b; cat <<CONF
gateway_proxy = true

[hosts]
"fd00::1" = ["10.9.0.1:4242"]

# A may reach everything in 10.2.0.0/16, through the proxy
[[inbound]]
proto = "any"
local_cidrs = ["10.2.0.0/16"]
CONF
} > b.toml

child() { unshare -n sleep 1000 & }
child; BPID=$!
child; HPID=$!
E= S= A= B=
# nsenter may run its command as a child: that goes first
cleanup() {
  for p in $E $S $B; do pkill -P $p 2>/dev/null; kill $p 2>/dev/null; done || true
  kill $A 2>/dev/null || true
  kill $BPID $HPID 2>/dev/null || true
}
trap cleanup EXIT
sleep 0.2
inb() { nsenter -t $BPID -n -- "$@"; }
inh() { nsenter -t $HPID -n -- "$@"; }
ip link set lo up
# the underlay between A and B
ip link add va type veth peer name vb
ip link set vb netns $BPID
ip addr add 10.9.0.1/24 dev va; ip link set va up
inb ip addr add 10.9.0.2/24 dev vb; inb ip link set vb up; inb ip link set lo up
# B's network, with H, which only knows its own network
inb ip link add b-lan type veth peer name lan
inb ip link set lan netns $HPID
inb ip addr add 10.2.0.1/16 dev b-lan; inb ip link set b-lan up
inh ip addr add 10.2.0.7/16 dev lan; inh ip link set lan up; inh ip link set lo up
# no forwarding on B; pings from B's own ICMP sockets, for root's group
inb sysctl -qw net.ipv4.ip_forward=0
# (only root's group exists in the user namespace)
inb sysctl -qw net.ipv4.ping_group_range="0 0"

inh python3 -I "$DIR/echo.py" server 7 &
E=$!
inh python3 -I "$DIR/tput.py" server 5001 &
S=$!
"$BIN" run --config a.toml 2>a.log &
A=$!
inb "$BIN" run --config b.toml 2>b.log &
B=$!
sleep 1
echo "--- ping through the proxy"
# the first ping triggers the handshake
ping -4 -c 5 -i 0.2 -W 2 10.2.0.7 | grep "packet loss" || true
echo "--- TCP and UDP through the proxy"
python3 -I "$DIR/echo.py" tcp 10.2.0.7 7
python3 -I "$DIR/echo.py" udp 10.2.0.7 7
echo "--- a closed port: refused"
python3 -I -c "
import socket
try:
    socket.create_connection(('10.2.0.7', 9), timeout=5)
    print('connected (WRONG)')
except ConnectionRefusedError:
    print('refused')
except Exception as e:
    print('WRONG:', e)
"
echo "--- a path smaller than the TUN MTU (as through PPPoE): the proxy's TCP still gets through"
ip link set va mtu 1400; inb ip link set vb mtu 1400
python3 -I "$DIR/echo.py" tcp 10.2.0.7 7
ip link set va mtu 1500; inb ip link set vb mtu 1500
echo "--- throughput"
python3 -I "$DIR/tput.py" client 10.2.0.7 5001 "$SECS"
sleep 0.5
echo "--- B's receive counters"
inb "$BIN" status counters --config b.toml 2>&1 | grep -E "^ *(gateway|delivered)" || true
cleanup
wait 2>/dev/null || true
echo "--- a.log"; cat a.log; echo "--- b.log"; cat b.log
