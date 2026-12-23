#!/bin/sh
# End-to-end test of a default route through the network (a full tunnel) on
# Linux: node C, this shell's network namespace, sends everything through
# gateway G, which serves the Internet with Weft's own proxy. I is a host on
# the Internet, which says from which address a connection comes: G's with
# the tunnel, C's own without. C finds G by name, from I's DNS server. Weft's
# own packets stay out of the tunnel (else nothing would arrive), over UDP and
# over a WebSocket, and so do those to H in C's local network. The route goes
# away on reload and comes back, C moves to another network, and nothing
# stays behind after Weft stops; if it's killed, the system's own default
# route counts again. IPv6 is left out on a kernel without it. Needs no
# root, only user namespaces:
#
#   cargo build --release
#   unshare -Urn scripts/e2e/full-tunnel.sh target/release/weft
set -e
BIN=$(realpath "$1")
DIR=$(dirname "$(realpath "$0")")
WORK=$(mktemp -d)
cd "$WORK"
V6=; [ -e /proc/sys/net/ipv6 ] && V6=1
# with IPv6 only
v6() { [ -z "$V6" ] || "$@"; }
C_ADDRESSES=10.42.0.1/24; G_ADDRESSES=10.42.0.2/24; LISTEN=0.0.0.0
if [ "$V6" ]; then
  C_ADDRESSES="fd00::1/64,$C_ADDRESSES"; G_ADDRESSES="fd00::2/64,$G_ADDRESSES"; LISTEN="[::]"
fi

for n in c g; do "$BIN" keygen --out $n >/dev/null 2>&1; done
"$BIN" ca --unencrypted --name "e2e CA" >/dev/null 2>&1
"$BIN" sign --ca-key ca.key --valid-for 1d --public-key c.pub --name c --addresses "$C_ADDRESSES" --groups test >/dev/null 2>&1
"$BIN" sign --ca-key ca.key --valid-for 1d --public-key g.pub --name g --addresses "$G_ADDRESSES" --groups test >/dev/null 2>&1
common() {
  cat <<CONF
listen = "$LISTEN:4242"
certificate = "$WORK/$1.crt"
key = "$WORK/$1.key"
ca = ["$WORK/ca.crt"]
# no CAP_IPC_LOCK in the user namespace, and too little memlock limit
lock_memory = false
local_api = "$WORK/$1.sock"
CONF
}
{ common c; cat <<CONF
tun_name = "weft0"
dns_servers = ["198.51.100.5:53"]
lighthouses = ["10.42.0.2"]

[hosts]
"10.42.0.2" = ["gateway.example:4242"]
CONF
} > without.toml
route() { printf '\n[[routes]]\nprefix = "%s"\nvia = "10.42.0.2"\n' "$1"; }
{ cat without.toml; route 0.0.0.0/0; v6 route ::/0; } > with.toml
# (nobody answers over UDP)
sed 's|"gateway.example:4242"|"gateway.example:4299", "ws://gateway.example:8080/weft"|' with.toml > websocket.toml
{ common g; cat <<CONF
gateway_proxy = true
am_lighthouse = true
websocket_listen = "10.8.0.2:8080"
websocket_path = "/weft"

[[inbound]]
proto = "any"
groups = ["test"]
local_cidrs = ["0.0.0.0/0", "::/0"]
CONF
} > g.toml
echo "10.8.0.2 gateway.example" > names

child() { unshare -n sleep 1000 & }
child; GPID=$!
child; RPID=$!
child; IPID=$!
child; HPID=$!
sleep 0.3
ing() { nsenter -t $GPID -n -- "$@"; }
inr() { nsenter -t $RPID -n -- "$@"; }
ini() { nsenter -t $IPID -n -- "$@"; }
inh() { nsenter -t $HPID -n -- "$@"; }
C=
cleanup() {
  kill $GPID $RPID $IPID $HPID 2>/dev/null || true
  # the bracket keeps the pattern from matching the shell running it
  pkill -f "[w]hoami.py server" || true
  pkill -f "[d]nsd.py 198.51.100.5" || true
  pkill -f "[w]eft run --config [cg].toml" || true
}
fail() {
  echo "FAIL: $1"
  set +e
  echo "--- rules"; ip rule; v6 ip -6 rule; ip route show table all | grep -v "table local"
  echo "--- c.log"; cat c.log; echo "--- g.log"; cat g.log
  cleanup
  exit 1
}

# link NAME NETWORK4 NETWORK6: an interface of R's to the namespace of $PID
link() {
  inr ip link add "r-$1" type veth peer name "$1"
  inr ip link set "$1" netns "$PID"
  inr ip addr add "$2.254/24" dev "r-$1"
  v6 inr ip -6 addr add "$3::ff/64" dev "r-$1" nodad
  inr ip link set "r-$1" up
}
# host RUN NAME NETWORK4 NETWORK6 HOST: its other end in the namespace of RUN,
# with the default route
host() {
  $1 ip addr add "$3.$5/24" dev "$2"
  v6 $1 ip -6 addr add "$4::$5/64" dev "$2" nodad
  $1 ip link set "$2" up
  $1 ip route add default via "$3.254"
  v6 $1 ip -6 route add default via "$4::ff"
}
inr ip link set lo up; ing ip link set lo up; ini ip link set lo up; ip link set lo up
inr sysctl -qw net.ipv4.ip_forward=1
v6 inr sysctl -qw net.ipv6.conf.all.forwarding=1
PID=$$ link wan 10.9.0 2001:db8:9
PID=$$ link wifi 10.7.0 2001:db8:7
PID=$GPID link uplink 10.8.0 2001:db8:8
PID=$IPID link web 198.51.100 2001:db8:1
host "" wan 10.9.0 2001:db8:9 1
host ing uplink 10.8.0 2001:db8:8 2
host ini web 198.51.100 2001:db8:1 5
# C's local network, with H
ip link add lan type veth peer name lan-h
ip link set lan-h netns $HPID
ip addr add 192.168.7.1/24 dev lan; ip link set lan up
inh ip addr add 192.168.7.9/24 dev lan-h; inh ip link set lan-h up
ini python3 -I "$DIR/whoami.py" server 7000 &
inh python3 -I "$DIR/whoami.py" server 7000 &
ini python3 -I "$DIR/dnsd.py" 198.51.100.5 53 "$WORK/names" 2>/dev/null &
ing "$BIN" run --config g.toml 2>g.log &

# seen WHAT HOST ADDRESS: HOST must see us come from ADDRESS, within 20 s
seen() {
  until=$(($(date +%s) + 20))
  while [ "$(date +%s)" -lt $until ]; do
    got=$(python3 -I "$DIR/whoami.py" ask "$2" 7000)
    if [ "$got" = "$3" ]; then echo "$1: $2 sees $got"; return; fi
    sleep 0.3
  done
  fail "$1: $2 sees $got, not $3"
}
direct() {
  seen "$1" 198.51.100.5 "${2:-10.9.0.1}"
  v6 seen "$1" 2001:db8:1::5 "${3:-2001:db8:9::1}"
}
tunnel() {
  seen "$1" 198.51.100.5 10.8.0.2
  v6 seen "$1" 2001:db8:1::5 2001:db8:8::2
  seen "$1" 192.168.7.9 192.168.7.1
}
RULES=2; v6 eval RULES=4
rules() { { ip rule; v6 ip -6 rule; } | grep -c "3056[45]:" || true; }
start() { "$BIN" run --config c.toml 2>>c.log & C=$!; }
stop() { kill $C; wait $C || fail "C exited with an error"; }

direct "before"
cp with.toml c.toml; start
tunnel "with the default route"
[ "$(rules)" = "$RULES" ] || fail "not two rules for each family"

cp without.toml c.toml; "$BIN" reload --config c.toml || fail "reload failed"
[ "$(rules)" = 0 ] || fail "rules without a default route"
direct "reloaded without it"
cp with.toml c.toml; "$BIN" reload --config c.toml || fail "reload failed"
tunnel "reloaded with it"

# someone else removes the rules, as systemd-networkd may
ip rule del priority 30565; v6 ip -6 rule del priority 30564
sleep 3
[ "$(rules)" = "$RULES" ] || fail "the rules aren't back"
tunnel "rules set up again"

# another network, as when a laptop leaves its cable for a Wi-Fi
ip link set wan down
host "" wifi 10.7.0 2001:db8:7 1
tunnel "in another network"

# a second network with a default route: only one can have it
sed 's/weft0/weft1/; s/^\(listen.*\)4242/\14243/; s/c\.sock/c2.sock/; /dns_servers/d; s/gateway.example/10.8.0.2/' with.toml > second.toml
"$BIN" run --config second.toml 2>second.log &
SECOND=$!
sleep 2
grep -q "only one at a time can have it" second.log || { cat second.log; fail "a second default route"; }
kill $SECOND; wait $SECOND || true
tunnel "after the second network stopped"

# killed, the system's own default route counts again; the next start gets
# along with what's left
pkill -KILL -P $C; kill -KILL $C; wait $C 2>/dev/null || true
direct "killed" 10.7.0.1 2001:db8:7::1
start
tunnel "started again"
stop
[ "$(rules)" = 0 ] || fail "rules stay behind"
direct "stopped" 10.7.0.1 2001:db8:7::1

cp websocket.toml c.toml; start
tunnel "over a WebSocket"
stop
# without the sandbox, the node makes all its sockets itself
sed -i 's/^lock_memory = false$/&\nsandbox = false/' c.toml; start
tunnel "over a WebSocket, without the sandbox"
stop
[ "$(rules)" = 0 ] || fail "rules stay behind without the sandbox"

# strict reverse path filtering would drop our peers' packets: refused
# (the higher one of an interface's own setting and that for all counts)
if sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.wifi.rp_filter=1 2>/dev/null; then
  cp with.toml c.toml
  ! timeout 10 "$BIN" run --config c.toml 2>strict.log || fail "strict filtering isn't refused"
  grep -q "rp_filter=2" strict.log || { cat strict.log; fail "strict filtering: no hint"; }
  sysctl -qw net.ipv4.conf.all.rp_filter=2
  start
  tunnel "loose filtering"
  stop
fi
cleanup
wait 2>/dev/null || true
echo "ok"
