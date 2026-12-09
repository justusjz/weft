#!/bin/sh
# End-to-end test on FreeBSD, as root: two nodes, A here and B in a vnet
# jail (its own network stack, like a network namespace), connected by an
# epair, B on an IPv4 socket. Pings and TCP over IPv6 and IPv4 through
# the tunnel, a reload through the local API and on SIGHUP, and on SIGTERM
# a clean stop that removes the tun devices (A's renamed, B's named by the
# system).
#
#   cargo build --release
#   scripts/e2e/freebsd.sh target/release/weft [SECONDS]
set -e
BIN=$(realpath "$1"); SECS=${2:-3}
DIR=$(dirname "$(realpath "$0")")
WORK=$(mktemp -d)
cd "$WORK"
JAIL=weft-e2e-$$
A= B= S= EPAIR=
cleanup() {
  for p in $S $A $B; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  jail -r "$JAIL" 2>/dev/null || true
  [ -z "$EPAIR" ] || ifconfig "${EPAIR}a" destroy 2>/dev/null || true
}
trap cleanup EXIT
fail() {
  echo "FAIL: $1"
  echo "--- a.log"; cat a.log; echo "--- b.log"; cat b.log
  exit 1
}

"$BIN" ca --unencrypted --name "e2e CA" >/dev/null 2>&1
for n in a b; do
  if [ $n = a ]; then i=1; else i=2; fi
  "$BIN" keygen --out $n >/dev/null 2>&1
  "$BIN" sign --ca-key ca.key --valid-for 1d --public-key $n.pub --name $n \
    --addresses fd00::$i/64,10.42.0.$i/24 --groups test >/dev/null 2>&1
done
for n in a b; do
  if [ $n = a ]; then peer=fd00::2; peer_ip=10.9.0.2; else peer=fd00::1; peer_ip=10.9.0.1; fi
  # no sandbox on FreeBSD yet; memory is locked (as root)
  cat > $n.toml <<CONF
listen = "[::]:4242"
certificate = "$WORK/$n.crt"
key = "$WORK/$n.key"
ca = ["$WORK/ca.crt"]
sandbox = false
local_api = "$WORK/$n.sock"

[hosts]
"$peer" = ["$peer_ip:4242"]
CONF
done
# A's device has a name of our choice (a renamed tun device); B listens
# on an IPv4 socket
sed -i '' "s|^sandbox = false|sandbox = false\ntun_name = \"weft$$\"|" a.toml
sed -i '' 's|^listen = .*|listen = "0.0.0.0:4242"|' b.toml
# B accepts pings and the throughput test; A only gets replies back
# through conntrack
cat >> b.toml <<CONF

[[inbound]]
proto = "icmp"

[[inbound]]
proto = "tcp"
port = 5001
groups = ["test"]
CONF

kldload -n if_epair
jail -c name="$JAIL" path=/ vnet persist allow.mlock
EPAIR=$(ifconfig epair create)
EPAIR=${EPAIR%a}
ifconfig "${EPAIR}b" vnet "$JAIL"
ifconfig "${EPAIR}a" inet 10.9.0.1/24 up
jexec "$JAIL" ifconfig lo0 up
jexec "$JAIL" ifconfig "${EPAIR}b" inet 10.9.0.2/24 up
before=$(ifconfig -l)

"$BIN" run --config a.toml 2>a.log &
A=$!
jexec "$JAIL" "$BIN" run --config "$WORK/b.toml" 2>b.log &
B=$!
sleep 1
ifconfig "weft$$" >/dev/null || fail "A's device isn't called weft$$"
# the first ping triggers the handshake
ping -6 -c 5 -i 0.2 fd00::2 | tail -2
ping -6 -c 1 -t 2 fd00::2 >/dev/null || fail "no IPv6 ping through the tunnel"
ping -4 -c 3 -i 0.2 10.42.0.2 | tail -2
ping -4 -c 1 -t 2 10.42.0.2 >/dev/null || fail "no IPv4 ping through the tunnel"
jexec "$JAIL" python3 -I "$DIR/tput.py" server 5001 &
S=$!
sleep 0.5
python3 -I "$DIR/tput.py" client fd00::2 5001 "$SECS" || fail "TCP over IPv6"
python3 -I "$DIR/tput.py" client 10.42.0.2 5001 "$SECS" || fail "TCP over IPv4"

"$BIN" reload --config a.toml || fail "weft reload failed"
kill -HUP $A
sleep 1
[ "$(grep -c "configuration reloaded" a.log)" -ge 2 ] || fail "the reloads didn't happen"
ping -6 -c 1 -t 2 fd00::2 >/dev/null || fail "no ping after the reloads"

kill $A
wait $A || fail "A exited with an error"
A=
kill $B
wait $B || fail "B exited with an error"
B=
[ "$(ifconfig -l)" = "$before" ] || fail "A's device is still there: $(ifconfig -l)"
jexec "$JAIL" ifconfig -l | grep -q tun && fail "B's device is still there"
echo "--- a.log"; cat a.log; echo "--- b.log"; cat b.log
echo "ok"
