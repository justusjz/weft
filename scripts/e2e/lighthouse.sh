#!/bin/sh
# End-to-end test of lighthouses: a lighthouse L in this shell's network
# namespace, and nodes A and B in child namespaces, each connected to L by
# a veth pair and routed through it. A and B only know L; A finds B through
# it. Needs no root, only user namespaces:
#
#   cargo build --release
#   unshare -Urn scripts/e2e/lighthouse.sh target/release/weft [THREADS] [SECONDS]
set -e
BIN=$(realpath "$1"); THREADS=${2:-1}; SECS=${3:-3}
DIR=$(dirname "$(realpath "$0")")
WORK=$(mktemp -d)
cd "$WORK"
"$BIN" ca --unencrypted --name "e2e CA" >/dev/null
"$BIN" keygen --out l >/dev/null
"$BIN" sign --ca-key ca.key --valid-for 1d --public-key l.pub --name l --addresses fd00::1/64 --groups test >/dev/null
"$BIN" keygen --out a >/dev/null
"$BIN" sign --ca-key ca.key --valid-for 1d --public-key a.pub --name a --addresses fd00::2/64,10.42.0.2/24 --groups test >/dev/null
"$BIN" keygen --out b >/dev/null
"$BIN" sign --ca-key ca.key --valid-for 1d --public-key b.pub --name b --addresses 10.42.0.3/24 --groups test >/dev/null
for n in l a b; do
  cat > $n.toml <<CONF
listen = "[::]:4242"
certificate = "$WORK/$n.crt"
key = "$WORK/$n.key"
ca = ["$WORK/ca.crt"]
threads = $THREADS
# no CAP_IPC_LOCK in the user namespace, and too little memlock limit
lock_memory = false
local_api = "$WORK/$n.sock"
CONF
done
echo 'am_lighthouse = true' >> l.toml
printf 'lighthouses = ["fd00::1"]\n[hosts]\n"fd00::1" = ["10.9.1.1:4242"]\n' >> a.toml
printf 'lighthouses = ["fd00::1"]\n[hosts]\n"fd00::1" = ["10.9.2.1:4242"]\n' >> b.toml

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
APID=$!
unshare -n sleep 1000 &
BPID=$!
sleep 0.2
ina() { nsenter -t $APID -n -- "$@"; }
inb() { nsenter -t $BPID -n -- "$@"; }
ip link set lo up
echo 1 > /proc/sys/net/ipv4/ip_forward
ip link add la type veth peer name va
ip link set va netns $APID
ip link add lb type veth peer name vb
ip link set vb netns $BPID
ip addr add 10.9.1.1/24 dev la; ip link set la up
ip addr add 10.9.2.1/24 dev lb; ip link set lb up
ina ip addr add 10.9.1.2/24 dev va; ina ip link set va up; ina ip link set lo up
ina ip route add default via 10.9.1.1
inb ip addr add 10.9.2.2/24 dev vb; inb ip link set vb up; inb ip link set lo up
inb ip route add default via 10.9.2.1

"$BIN" run --config l.toml 2>l.log &
L=$!
ina "$BIN" run --config a.toml 2>a.log &
A=$!
inb "$BIN" run --config b.toml 2>b.log &
B=$!
sleep 1
# the first ping triggers the lookup and the handshake; B has only an IPv4
# address, which the lighthouse finds it by
ina ping -4 -c 5 -i 0.2 10.42.0.3 | tail -2
inb python3 -I "$DIR/tput.py" server 5001 &
S=$!
sleep 0.5
ina python3 -I "$DIR/tput.py" client 10.42.0.3 5001 "$SECS"
sleep 0.5
# the bracket keeps these patterns from matching the shell running them
kill $S $L $A $B 2>/dev/null || true
pkill -f "[t]put.py server" || true
pkill -f "[w]eft run --config" || true
kill $APID $BPID 2>/dev/null || true
wait 2>/dev/null || true
for n in l a b; do echo "--- $n.log"; cat $n.log; done
