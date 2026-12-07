#!/bin/sh
# End-to-end test with real handshakes: a CA, two nodes with certificates
# (IPv6 and IPv4 addresses) and TOML configs, each in its own network
# namespace, connected by a veth pair. Needs no root, only user namespaces:
#
#   cargo build --release
#   unshare -Urn scripts/e2e/nodes.sh target/release/weft [THREADS] [SECONDS] [LIFETIME]
#
# This shell's network namespace is A; B is a child namespace.
set -e
BIN=$(realpath "$1"); THREADS=${2:-1}; SECS=${3:-5}; LIFETIME=${4:-900}
DIR=$(dirname "$(realpath "$0")")
WORK=$(mktemp -d)
cd "$WORK"
"$BIN" ca --unencrypted --name "e2e CA" >/dev/null
"$BIN" keygen --out a >/dev/null
"$BIN" sign --ca-key ca.key --valid-for 1d --public-key a.pub --name a --addresses fd00::1/64,10.42.0.1/24,10.43.0.1/16 --groups test >/dev/null
"$BIN" keygen --out b >/dev/null
"$BIN" sign --ca-key ca.key --valid-for 1d --public-key b.pub --name b --addresses fd00::2/64,10.42.0.2/24,10.43.0.2/16 --groups test >/dev/null
for n in a b; do
  if [ $n = a ]; then peer=fd00::2; peer_ip=10.9.0.2; else peer=fd00::1; peer_ip=10.9.0.1; fi
  cat > $n.toml <<CONF
listen = "[::]:4242"
certificate = "$WORK/$n.crt"
key = "$WORK/$n.key"
ca = ["$WORK/ca.crt"]
threads = $THREADS
# no CAP_IPC_LOCK in the user namespace, and too little memlock limit
lock_memory = false
local_api = "$WORK/$n.sock"
tunnel_lifetime = $LIFETIME

[hosts]
"$peer" = ["$peer_ip:4242"]
CONF
done
# B accepts pings and the throughput test; A has no rules, so replies
# only get back to it through conntrack
cat >> b.toml <<CONF

[[inbound]]
proto = "icmp"

[[inbound]]
proto = "tcp"
port = 5001
groups = ["test"]
CONF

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
# the first ping triggers the handshake
ping -6 -c 5 -i 0.2 fd00::2 | tail -2
inb python3 -I "$DIR/tput.py" server 5001 &
S=$!
sleep 0.5
python3 -I "$DIR/tput.py" client fd00::2 5001 "$SECS"
# and over IPv4, through the same tunnel
ping -4 -c 3 -i 0.2 10.42.0.2 | tail -2
# the second IPv4 address (added through netlink)
ping -4 -c 3 -i 0.2 10.43.0.2 | tail -2
python3 -I "$DIR/tput.py" client 10.42.0.2 5001 "$SECS"
sleep 0.5
# the bracket keeps these patterns from matching the shell running them
kill $S $A $B 2>/dev/null || true
pkill -f "[t]put.py server" || true
pkill -f "[w]eft run --config" || true
kill $BPID 2>/dev/null || true
wait 2>/dev/null || true
echo "--- a.log"; cat a.log; echo "--- b.log"; cat b.log
