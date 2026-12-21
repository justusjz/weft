#!/bin/sh
# End-to-end test of reloading, on SIGHUP and with `weft reload` (the
# local API), with two nodes like nodes.sh:
#
# 1. B allows pings: they pass, and `weft status` shows the tunnel.
# 2. B's rules change to no longer allow them (SIGHUP): they're dropped,
#    on the same tunnel.
# 3. B gets a new certificate (with a new key), and pings are allowed
#    again (`weft reload --local-api`): B rekeys, and pings pass.
# 4. B's MTU changes (`weft reload --config`): B sets its TUN device's MTU
#    and rekeys, and pings pass; its config also gets a setting that needs
#    a restart: B warns.
# 5. B's config is broken: `weft reload` fails with the reason, and B
#    keeps running with the old one, and `weft status` shows both the
#    last reload that worked and this one.
#
# Needs no root, only user namespaces:
#
#   cargo build --release
#   unshare -Urn scripts/e2e/reload.sh target/release/weft
set -e
BIN=$(realpath "$1")
WORK=$(mktemp -d)
cd "$WORK"
"$BIN" ca --unencrypted --name "e2e CA" >/dev/null
"$BIN" keygen --out a >/dev/null
"$BIN" sign --ca-key ca.key --valid-for 1d --public-key a.pub --name a --addresses fd00::1/64 --groups test >/dev/null
"$BIN" keygen --out b >/dev/null
"$BIN" sign --ca-key ca.key --valid-for 1d --public-key b.pub --name b --addresses fd00::2/64 --groups test >/dev/null
# B's next certificate
"$BIN" keygen --out b2 >/dev/null
"$BIN" sign --ca-key ca.key --valid-for 1d --public-key b2.pub --name b --addresses fd00::2/64 --groups test,new --out b2 >/dev/null
config() {
  n=$1; crt=$2; peer=$3; peer_ip=$4; rules=$5
  cat <<CONF
listen = "[::]:4242"
certificate = "$WORK/$crt.crt"
key = "$WORK/$crt.key"
ca = ["$WORK/ca.crt"]
# no CAP_IPC_LOCK in the user namespace, and too little memlock limit
lock_memory = false
local_api = "$WORK/$n.sock"
$6

[hosts]
"$peer" = ["$peer_ip:4242"]
$rules
CONF
}
ICMP='[[inbound]]
proto = "icmp"'
config a a fd00::2 10.9.0.2 "" > a.toml
config b b fd00::1 10.9.0.1 "$ICMP" > b.toml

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
# $B is the shell running nsenter; signals must go to weft itself (the
# bracket keeps the pattern from matching this shell)
WEFT_B=$(pgrep -f "[w]eft run --config b.toml")
ping_b() { echo "--- $1"; ping -6 -c 5 -i 0.2 -W 1 fd00::2 | grep "packet loss" || true; }

ping_b "1. pings allowed"
echo "--- weft status (A)"; "$BIN" status --local-api "$WORK/a.sock"
echo "--- weft status peer b (A)"; "$BIN" status --config a.toml peer b
echo "--- weft status --watch 1 (A), the second snapshot, while pinging"
ping -6 -c 10 -i 0.2 -s 1000 fd00::2 >/dev/null & PING=$!
timeout 1.5 "$BIN" status --local-api "$WORK/a.sock" --watch 1 | awk '/^weft /{n++} n==2' || true
wait $PING || true
echo "--- weft status --json (B): $("$BIN" status --local-api "$WORK/b.sock" --json | grep -c '"state": "up"') peer(s) up"
config b b fd00::1 10.9.0.1 "" "allow_icmp = false" > b.toml
kill -HUP $WEFT_B; sleep 0.5
ping_b "2. pings no longer allowed"
echo "--- weft status counters (B): the firewall's drops"; inb "$BIN" status --local-api "$WORK/b.sock" counters
config b b2 fd00::1 10.9.0.1 "$ICMP" > b.toml
echo "--- weft reload --local-api"; "$BIN" reload --local-api "$WORK/b.sock"; sleep 0.5
ping_b "3. new certificate, pings allowed again"
echo "--- weft status firewall (B): counted since the reload"; inb "$BIN" status --config b.toml firewall
echo "--- weft status conntrack b (A): its pings, whose replies need conntrack"; "$BIN" status --config a.toml conntrack b
config b b2 fd00::1 10.9.0.1 "$ICMP" "mtu = 1300
threads = 3" > b.toml
echo "--- 4. weft reload --config"; "$BIN" reload --config b.toml; sleep 0.5
echo "B's $(inb ip link show tun0 | grep -o 'mtu [0-9]*')"
ping_b "4. new MTU, pings pass"
echo "this is not TOML" > b.toml
echo "--- weft reload, broken config"
"$BIN" reload --local-api "$WORK/b.sock" || echo "(exit status $?)"
ping_b "5. broken config: the old one stays"
echo "--- weft status (B): the reloads"; inb "$BIN" status --local-api "$WORK/b.sock" | grep -A3 "^reload"

kill $A $WEFT_B 2>/dev/null || true
kill $BPID 2>/dev/null || true
wait 2>/dev/null || true
echo "--- a.log"; cat a.log; echo "--- b.log"; cat b.log
