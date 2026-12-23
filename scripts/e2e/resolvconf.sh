#!/bin/sh
# End-to-end test of the DNS zones where only /etc/resolv.conf says whom
# programs ask: Linux without systemd-resolved. In namespaces, with an /etc
# of its own, so that the system's isn't touched: a node with the zone
# `internal`, and the lighthouse that answers for it and the LAN's DNS
# servers in another network namespace.
#
#   cargo build --release
#   unshare -Urnm scripts/e2e/resolvconf.sh target/release/weft
#
# Also for musl's C library, which asks all servers at once: in an Alpine
# container, with a static binary.
set -e
BIN=$(realpath "$1")
HERE=$(dirname "$(realpath "$0")")
WORK=$(mktemp -d)
cd "$WORK"
CONF=/etc/resolv.conf
BACKUP=/etc/resolv.conf.before-weft
LAN= PIDS= HOME_PID= SECOND=
cleanup() {
  for p in $HOME_PID $SECOND $PIDS $LAN; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$WORK" 2>/dev/null || true
}
trap cleanup EXIT
fail() {
  echo "FAIL: $*"
  echo "--- $CONF"; ls -l /etc/resolv.conf*; cat $CONF
  echo "--- home.log"; cat home.log; echo "--- l.log"; cat l.log
  exit 1
}
# as programs do, through the C library
lookup() { # family, name
  python3 -I -c 'import socket, sys
try:
    found = socket.getaddrinfo(sys.argv[2], None, getattr(socket, sys.argv[1]), socket.SOCK_STREAM)
    print(" ".join(sorted({a[4][0] for a in found})))
except socket.gaierror:
    pass' "$1" "$2"
}
# NAME's IPv4 addresses, as programs get them through the C library, must
# be $2, within 12 seconds (others' changes are noticed after 5)
expect() {
  for _ in $(seq 40); do
    got=$(lookup AF_INET "$1")
    [ "$got" = "$2" ] && { echo "$1: ${got:-(none)}"; return; }
    sleep 0.3
  done
  fail "$1: got \"$got\", want \"$2\" ($3)"
}
until_true() {
  what=$1; shift
  for _ in $(seq 50); do "$@" >/dev/null 2>&1 && return; sleep 0.2; done
  fail "$what"
}

mkdir etc
mount -t tmpfs none etc
for f in passwd group ssl ld.so.cache ld.so.conf alternatives; do
  [ ! -e /etc/$f ] || cp -r /etc/$f etc/ 2>/dev/null || true
done
printf '127.0.0.1 localhost\n' > etc/hosts
printf 'hosts: files dns\npasswd: files\ngroup: files\n' > etc/nsswitch.conf
mount --bind etc /etc

# the LAN: 10.9.0.1 (its DNS server and the lighthouse), and 10.9.0.2
unshare -n sleep 1000 &
LAN=$!
# (not a function: one in the background would be a shell of its own)
lan="nsenter --net=/proc/$LAN/ns/net"
until_true "no LAN" sh -c "[ \$(readlink /proc/$LAN/ns/net) != \$(readlink /proc/self/ns/net) ]"
ip link set lo up
ip link add lan0 type veth peer name eth0 netns $LAN
ip addr add 10.9.0.5/24 dev lan0
ip link set lan0 up
$lan ip addr add 10.9.0.1/24 dev eth0
$lan ip addr add 10.9.0.2/24 dev eth0
$lan ip link set eth0 up
$lan ip link set lo up
printf '192.0.2.1 www.example.com\n192.0.2.2 printer.internal\n192.0.2.3 big.internal\n192.0.2.4 host.lan\n' > names1
printf '192.0.2.11 www.example.com\n192.0.2.12 printer.internal\n' > names2
$lan python3 -I "$HERE/dnsd.py" 10.9.0.1 53 names1 & PIDS="$PIDS $!"
$lan python3 -I "$HERE/dnsd.py" 10.9.0.2 53 names2 & PIDS="$PIDS $!"

"$BIN" ca --unencrypted --name "e2e CA" >/dev/null 2>&1
node() { # name, number
  "$BIN" keygen --out "$1" >/dev/null 2>&1
  "$BIN" sign --ca-key ca.key --valid-for 1d --public-key "$1.pub" --name "$1" \
    --addresses "fd00::$2/64,10.42.0.$2/24" --hostnames "$1" >/dev/null 2>&1
  cat > "$1.base" <<EOF
listen = "[::]:$((4240 + $2))"
certificate = "$WORK/$1.crt"
key = "$WORK/$1.key"
ca = ["$WORK/ca.crt"]
lock_memory = false
local_api = "$WORK/$1.sock"
report_interval = 1
EOF
}
node l 1; node home 2; node second 3
{ cat l.base; printf 'am_lighthouse = true\n[dns.serve]\nzone = "internal"\n'; } > l.toml
for n in home second; do
  printf 'lighthouses = ["fd00::1"]\n[hosts]\n"fd00::1" = ["10.9.0.1:4241"]\n' >> $n.base
done
zones() { # network, zones
  cp "$1.base" "$1.toml"
  [ -z "$2" ] || printf '[dns]\nresolver = true\n[[dns.forward]]\nzones = [%s]\nservers = ["fd00::1"]\n' \
    "$2" >> "$1.toml"
}
$lan "$BIN" run --config l.toml 2>l.log & PIDS="$PIDS $!"
start() { "$BIN" run --config "$1.toml" 2>>"$1.log" & }
ours() { grep -q "^# weft: " $CONF; }
# only the parent: the node then ends by itself (maybe as a zombie, if this
# container's init doesn't care)
kill_home() {
  NODE=$(pgrep -P $HOME_PID)
  kill -KILL $HOME_PID; wait $HOME_PID 2>/dev/null || true
  until_true "the node outlives its parent" ended
}
ended() { [ ! -e "/proc/$NODE" ] || grep -q "^State:.Z" "/proc/$NODE/status"; }
stop() { kill "$1" || fail "stopped by itself"; wait "$1" || fail "didn't stop cleanly"; }

printf 'nameserver 10.9.0.1\nsearch lan\noptions trust-ad timeout:2\n' > $CONF
cp $CONF before
zones home '"internal"'
expect www.example.com 192.0.2.1 "before"
expect home.internal "" "before"
start home; HOME_PID=$!

expect home.internal 10.42.0.2 "from the lighthouse"
[ "$(lookup AF_INET6 home.internal)" = fd00::2 ] || fail "no IPv6"
expect www.example.com 192.0.2.1 "not a zone's"
expect printer.internal 192.0.2.2 "the LAN's server knows it"
expect big.internal 192.0.2.3 "over TCP"
expect host 192.0.2.4 "with the search domain"
grep -q '^options timeout:2$' $CONF || fail "the options"
[ "$(stat -c %a $CONF)" = 644 ] || fail "not readable for all"
[ "$(sed -n 's/^ *Cap\(Eff\|Bnd\):.*\(....\)$/\2/p' /proc/$HOME_PID/status | sort -u)" != "ffff" ] ||
  fail "the parent kept its capabilities"

echo "- another network: a DHCP client writes the file"
printf 'nameserver 10.9.0.2\n' > $CONF
until_true "not ours again" ours
expect home.internal 10.42.0.2 "still"
expect www.example.com 192.0.2.11 "the other server"
expect printer.internal 192.0.2.12 "the other server, through Weft"

echo "- a second network"
zones second '"other"'
start second; SECOND=$!
until_true "no message about the second network" grep -q "Only one network per machine" second.log
expect home.internal 10.42.0.2 "with a second network"
stop $SECOND
ours || fail "the second network's end took the first's settings"

echo "- zones come and go"
zones home ""
"$BIN" reload --config home.toml || fail "reload"
[ "$(cat $CONF)" = "nameserver 10.9.0.2" ] || fail "not theirs again"
[ ! -e $BACKUP ] || fail "the backup is left"
zones home '"internal"'
"$BIN" reload --config home.toml 2>/dev/null || true
stop $HOME_PID
[ "$(cat $CONF)" = "nameserver 10.9.0.2" ] || fail "not restored"

echo "- a link, as Debian's resolvconf has it"
mkdir /etc/run
cp before /etc/run/resolv.conf
ln -sf run/resolv.conf $CONF
start home; HOME_PID=$!
expect home.internal 10.42.0.2 "with a link"
printf 'nameserver 10.9.0.2\n' > /etc/run/resolv.conf
expect www.example.com 192.0.2.11 "its target changed"
stop $HOME_PID
[ "$(readlink $CONF)" = run/resolv.conf ] || fail "the link isn't back"

echo "- killed"
rm $CONF; cp before $CONF
start home; HOME_PID=$!
expect home.internal 10.42.0.2 "to be killed"
"$BIN" restore-dns | grep -q "nothing to restore" || fail "a running node's settings"
ours || fail "a running node's settings are gone"
kill_home
ours || fail "who restored it?"
"$BIN" restore-dns | grep -q "^restored" || fail "restore-dns"
cmp before $CONF || fail "not as before"
expect www.example.com 192.0.2.1 "without Weft"
# the next start does it as well, also if it has no zones itself
start home; HOME_PID=$!
expect home.internal 10.42.0.2 "to be killed again"
kill_home
zones home ""
start home; HOME_PID=$!
until_true "not restored at the start" cmp before $CONF
expect www.example.com 192.0.2.1 "restored at the start"
stop $HOME_PID
zones home '"internal"'

echo "- a file mounted there, as in containers"
cp before mounted
mount --bind mounted $CONF
start home; HOME_PID=$!
expect home.internal 10.42.0.2 "in a container"
expect www.example.com 192.0.2.1 "in a container"
stop $HOME_PID
cmp before $CONF || fail "not as before in a container"
umount $CONF

echo "- not writable"
mount -o remount,bind,ro /etc
start home; HOME_PID=$!
wait $HOME_PID && fail "started, though it can't have zones"
grep -q "isn't writable" home.log || fail "no reason why"
echo PASS
