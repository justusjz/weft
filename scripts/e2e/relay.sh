#!/bin/sh
# End-to-end test of relaying: like nat.sh, but both NATs choose a new
# random port for every destination ("symmetric" NATs), so A and B can't
# reach each other directly, not even with hole punching. B uses L, which
# is lighthouse and relay at once, as its relay. Needs no root, only user
# namespaces:
#
#   cargo build --release
#   unshare -Urn scripts/e2e/relay.sh target/release/weft [THREADS] [SECONDS]
set -e
BIN=$(realpath "$1"); THREADS=${2:-1}; SECS=${3:-3}
DIR=$(dirname "$(realpath "$0")")
WORK=$(mktemp -d)
cd "$WORK"
"$BIN" ca --unencrypted --name "e2e CA" >/dev/null
"$BIN" keygen --out l >/dev/null
"$BIN" sign --ca-key ca.key --valid-for 1d --public-key l.pub --name l --addresses fd00::1/64 --groups test >/dev/null
"$BIN" keygen --out a >/dev/null
"$BIN" sign --ca-key ca.key --valid-for 1d --public-key a.pub --name a --addresses fd00::2/64 --groups test >/dev/null
"$BIN" keygen --out b >/dev/null
"$BIN" sign --ca-key ca.key --valid-for 1d --public-key b.pub --name b --addresses fd00::3/64 --groups test >/dev/null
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
printf 'am_lighthouse = true\nam_relay = true\n' >> l.toml
echo 'relays = ["fd00::1"]' >> b.toml
for n in a b; do
  printf 'lighthouses = ["fd00::1"]\n[hosts]\n"fd00::1" = ["10.9.0.1:4242"]\n' >> $n.toml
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

ns() { unshare -n sleep 1000 >/dev/null 2>&1 & echo $!; }
RA=$(ns); RB=$(ns); A=$(ns); B=$(ns)
sleep 0.2
inns() { pid=$1; shift; nsenter -t "$pid" -n -- "$@"; }
ip link set lo up
echo 1 > /proc/sys/net/ipv4/ip_forward
# the internet: L at 10.9.0.1 (on lo, reached through its interfaces
# 10.9.1.1 and 10.9.2.1, so it must answer from the address packets
# arrived at), routers A and B at 10.9.1.2 and 10.9.2.2
ip link add l-ra type veth peer name ra-wan; ip link set ra-wan netns $RA
ip link add l-rb type veth peer name rb-wan; ip link set rb-wan netns $RB
ip addr add 10.9.0.1/32 dev lo
ip addr add 10.9.1.1/24 dev l-ra; ip link set l-ra up
ip addr add 10.9.2.1/24 dev l-rb; ip link set l-rb up
for side in a b; do
  if [ $side = a ]; then R=$RA; N=$A; i=1; else R=$RB; N=$B; i=2; fi
  ip link add r$side-lan type veth peer name $side-eth
  ip link set r$side-lan netns $R; ip link set $side-eth netns $N
  inns $R ip link set lo up
  inns $R ip addr add 10.9.$i.2/24 dev r$side-wan; inns $R ip link set r$side-wan up
  inns $R ip addr add 192.168.$i.1/24 dev r$side-lan; inns $R ip link set r$side-lan up
  inns $R ip route add default via 10.9.$i.1
  # internet latency: 10 ms per link and direction, so 40 ms between the
  # routers. Hole punching needs both sides to send within that time of
  # each other; without latency, A's handshake setup alone takes longer.
  tc qdisc add dev l-r$side root netem delay 10ms
  inns $R tc qdisc add dev r$side-wan root netem delay 10ms
  inns $R sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
  inns $R nft add table ip nat
  inns $R nft add chain ip nat post '{ type nat hook postrouting priority 100; }'
  inns $R nft add rule ip nat post oifname r$side-wan masquerade fully-random
  inns $N ip link set lo up
  inns $N ip addr add 192.168.$i.2/24 dev $side-eth; inns $N ip link set $side-eth up
  inns $N ip route add default via 192.168.$i.1
done

"$BIN" run --config l.toml 2>l.log &
LP=$!
inns $A "$BIN" run --config a.toml 2>a.log &
AP=$!
inns $B "$BIN" run --config b.toml 2>b.log &
BP=$!
sleep 1
# the first ping triggers the lookup, the punching and the handshake
inns $A ping -6 -c 10 -i 0.2 fd00::3 | tail -2
inns $B python3 -I "$DIR/tput.py" server 5001 &
S=$!
sleep 0.5
inns $A timeout $((SECS + 5)) python3 -I "$DIR/tput.py" client fd00::3 5001 "$SECS" || echo "client failed"
sleep 0.5
echo "--- weft status hostmap (L)"; "$BIN" status --config l.toml hostmap
echo "--- weft status relay (L)"; "$BIN" status --config l.toml relay
echo "--- weft status (A): what L saw of A"; inns $A "$BIN" status --config a.toml | grep -E "^(listen|reports):"
# B stops: A hears it, though B leaves its relay too
kill $BP; sleep 1
FAILED=
grep -q 'tunnel removed peer=fd00::3 reason="closed by the peer"' a.log ||
  { echo "FAIL: A didn't hear that B stopped"; FAILED=1; }
# the bracket keeps these patterns from matching the shell running them
kill $S $LP $AP $BP 2>/dev/null || true
pkill -f "[t]put.py server" || true
pkill -f "[w]eft run --config" || true
kill $RA $RB $A $B 2>/dev/null || true
wait 2>/dev/null || true
for n in l a b; do echo "--- $n.log"; cat $n.log; done
[ -z "$FAILED" ]
