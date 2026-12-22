#!/bin/sh
# End-to-end test of a lighthouse's DNS server ([dns.serve]): a lighthouse L
# in this shell's network namespace, and nodes A and B in child namespaces.
# A asks L for the hostnames in the certificates, over UDP and TCP, IPv4 and
# IPv6; a shared name loses B once B stops, and the zone changes with a
# reload. Needs no root, only user namespaces:
#
#   cargo build --release
#   unshare -Urn scripts/e2e/hostnames.sh target/release/weft
set -e
BIN=$(realpath "$1")
HERE=$(dirname "$(realpath "$0")")
WORK=$(mktemp -d)
cd "$WORK"
"$BIN" ca --unencrypted --name "e2e CA" >/dev/null
node() { # name, number, hostnames
  "$BIN" keygen --out "$1" >/dev/null
  "$BIN" sign --ca-key ca.key --valid-for 1d --public-key "$1.pub" --name "$1" \
    --addresses "fd00::$2/64,10.42.0.$2/24" --hostnames "$3" >/dev/null
  cat > "$1.toml" <<CONF
listen = "[::]:4242"
certificate = "$WORK/$1.crt"
key = "$WORK/$1.key"
ca = ["$WORK/ca.crt"]
tun_name = "weft0"
# no CAP_IPC_LOCK in the user namespace, and too little memlock limit
lock_memory = false
local_api = "$WORK/$1.sock"
report_interval = 1
CONF
}
node l 1 dns
node a 2 a,web
node b 3 b,web
cat >> l.toml <<CONF
am_lighthouse = true

[dns.serve]
zone = "internal"
CONF
i=1
for n in a b; do
  cat >> $n.toml <<CONF
lighthouses = ["fd00::1"]

[hosts]
"fd00::1" = ["10.9.$i.1:4242"]
CONF
  i=$((i + 1))
done

unshare -n sleep 1000 &
APID=$!
unshare -n sleep 1000 &
BPID=$!
# also when something fails: the namespaces' processes hold our output open
trap 'kill $APID $BPID $L $A $B 2>/dev/null || true' EXIT
sleep 0.2
ns() { pid=$1; shift; nsenter -t "$pid" -n -- "$@"; }
ip link set lo up
i=1
for pid in $APID $BPID; do
  ip link add l$i type veth peer name v$i
  ip link set v$i netns "$pid"
  ip addr add 10.9.$i.1/24 dev l$i; ip link set l$i up
  ns "$pid" ip addr add 10.9.$i.2/24 dev v$i
  ns "$pid" ip link set v$i up
  ns "$pid" ip link set lo up
  i=$((i + 1))
done
"$BIN" run --config l.toml 2>l.log &
L=$!
ns $APID "$BIN" run --config a.toml 2>a.log &
A=$!
ns $BPID "$BIN" run --config b.toml 2>b.log &
B=$!

fail() { echo "FAIL: $*"; tail -n 20 ./*.log; exit 1; }
ask() { ns $APID python3 -I "$HERE/dnsq.py" "$@" || true; }
# the answer must be $1; within a few seconds, since nodes come and go
expect() {
  want=$1; shift
  for _ in $(seq 40); do
    got=$(ask "$@")
    [ "$got" = "$want" ] && { echo "$*: $got"; return; }
    sleep 0.25
  done
  fail "$*: got \"$got\", want \"$want\""
}
expect "10.42.0.2 10.42.0.3" 10.42.0.1 web.internal
for how in "10.42.0.1" "fd00::1" "--tcp 10.42.0.1" "--tcp fd00::1"; do
  # shellcheck disable=SC2086
  expect "10.42.0.3" $how B.Internal
  # shellcheck disable=SC2086
  expect "fd00::2 fd00::3" --aaaa $how web.internal
done
expect "10.42.0.1" 10.42.0.1 dns.internal
expect "REFUSED" 10.42.0.1 nobody.internal
expect "REFUSED" fd00::1 example.com

kill $B
expect "10.42.0.2" 10.42.0.1 web.internal
expect "REFUSED" 10.42.0.1 b.internal

sed -i 's/^zone = .*/zone = "home.arpa"/' l.toml
kill -HUP $L
expect "10.42.0.2" 10.42.0.1 web.home.arpa
expect "REFUSED" 10.42.0.1 web.internal
echo PASS
