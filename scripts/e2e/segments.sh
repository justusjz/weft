#!/bin/sh
# End-to-end test of segments: a lighthouse L in this shell's network
# namespace, and nodes A, B and C in child namespaces, routed through it.
# A and B are in the segment "friends", which forwards LocalSend's multicast
# group and the IPv4 broadcast address; C is in "printer", which forwards
# the same group. A's multicast and broadcast must reach B, and not C. Needs
# no root, only user namespaces:
#
#   cargo build --release
#   unshare -Urn scripts/e2e/segments.sh target/release/weft
set -e
BIN=$(realpath "$1")
WORK=$(mktemp -d)
cd "$WORK"
"$BIN" ca --unencrypted --name "e2e CA" >/dev/null
"$BIN" keygen --out l >/dev/null
"$BIN" sign --ca-key ca.key --valid-for 1d --public-key l.pub --name l --addresses fd00::1/64 >/dev/null
"$BIN" keygen --out a >/dev/null
"$BIN" sign --ca-key ca.key --valid-for 1d --public-key a.pub --name a --addresses 10.42.0.2/24 --segments friends >/dev/null
"$BIN" keygen --out b >/dev/null
"$BIN" sign --ca-key ca.key --valid-for 1d --public-key b.pub --name b --addresses 10.42.0.3/24 --segments friends >/dev/null
"$BIN" keygen --out c >/dev/null
"$BIN" sign --ca-key ca.key --valid-for 1d --public-key c.pub --name c --addresses 10.42.0.4/24 --segments printer >/dev/null
for n in l a b c; do
  cat > $n.toml <<CONF
listen = "[::]:4242"
certificate = "$WORK/$n.crt"
key = "$WORK/$n.key"
ca = ["$WORK/ca.crt"]
tun_name = "weft0"
# no CAP_IPC_LOCK in the user namespace, and too little memlock limit
lock_memory = false
local_api = "$WORK/$n.sock"
report_interval = 2
CONF
done
echo 'am_lighthouse = true' >> l.toml
for n in a b c; do
  cat >> $n.toml <<CONF
lighthouses = ["fd00::1"]

[[inbound]]
proto = "udp"
port = 53317

[[inbound]]
proto = "udp"
port = 9999
CONF
done
cat >> a.toml <<CONF

[segments.friends]
forward = ["224.0.0.167:53317", "10.42.0.255:9999"]

[hosts]
"fd00::1" = ["10.9.1.1:4242"]
CONF
cat >> b.toml <<CONF

[segments.friends]
forward = ["224.0.0.167:53317", "10.42.0.255:9999"]

[hosts]
"fd00::1" = ["10.9.2.1:4242"]
CONF
cat >> c.toml <<CONF

[segments.printer]
forward = ["224.0.0.167:53317", "10.42.0.255:9999"]

[hosts]
"fd00::1" = ["10.9.3.1:4242"]
CONF

unshare -n sleep 1000 &
APID=$!
unshare -n sleep 1000 &
BPID=$!
unshare -n sleep 1000 &
CPID=$!
# also when something fails: the namespaces' processes hold our output open
trap 'kill $APID $BPID $CPID $L $A $B $C 2>/dev/null || true' EXIT
sleep 0.2
ns() { pid=$1; shift; nsenter -t "$pid" -n -- "$@"; }
ip link set lo up
echo 1 > /proc/sys/net/ipv4/ip_forward
i=1
for pid in $APID $BPID $CPID; do
  ip link add l$i type veth peer name v$i
  ip link set v$i netns "$pid"
  ip addr add 10.9.$i.1/24 dev l$i; ip link set l$i up
  ns "$pid" ip addr add 10.9.$i.2/24 dev v$i
  ns "$pid" ip link set v$i up
  ns "$pid" ip link set lo up
  ns "$pid" ip route add default via 10.9.$i.1
  i=$((i + 1))
done

"$BIN" run --config l.toml 2>l.log &
L=$!
ns $APID "$BIN" run --config a.toml 2>a.log &
A=$!
ns $BPID "$BIN" run --config b.toml 2>b.log &
B=$!
ns $CPID "$BIN" run --config c.toml 2>c.log &
C=$!
# everyone reports, and learns the others with its next Report
sleep 5

# receive for 3 s on the group and the broadcast port, print what came
cat > listen.py <<'PY'
import socket, sys, select
own = sys.argv[1]
group = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
group.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
group.bind(("224.0.0.167", 53317))
group.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                 socket.inet_aton("224.0.0.167") + socket.inet_aton(own))
bcast = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
bcast.bind(("0.0.0.0", 9999))
got = []
while True:
    ready, _, _ = select.select([group, bcast], [], [], 3)
    if not ready:
        break
    for s in ready:
        data, src = s.recvfrom(2048)
        got.append(f"{data.decode()} from {src[0]}")
print(sorted(got))
PY
ns $BPID python3 -I listen.py 10.42.0.3 > b.got &
LB=$!
ns $CPID python3 -I listen.py 10.42.0.4 > c.got &
LC=$!
sleep 0.5
ns $APID python3 -I -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton("10.42.0.2"))
s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
# the first ones wait for the tunnels
for i in range(3):
    s.sendto(b"announce", ("224.0.0.167", 53317))
    s.sendto(b"broadcast", ("10.42.0.255", 9999))
'
wait $LB $LC
echo "B got: $(cat b.got)"
echo "C got: $(cat c.got)"

kill $L $A $B $C 2>/dev/null || true
kill $APID $BPID $CPID 2>/dev/null || true
wait 2>/dev/null || true
for n in l a b c; do echo "--- $n.log"; cat $n.log; done
expected="['announce from 10.42.0.2', 'announce from 10.42.0.2', 'announce from 10.42.0.2', 'broadcast from 10.42.0.2', 'broadcast from 10.42.0.2', 'broadcast from 10.42.0.2']"
if [ "$(cat "$WORK/b.got")" = "$expected" ] && [ "$(cat "$WORK/c.got")" = "[]" ]; then
  echo "PASS"
else
  echo "FAIL"
  exit 1
fi
