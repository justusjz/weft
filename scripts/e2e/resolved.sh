#!/bin/sh
# End-to-end test of the zones on Linux with systemd-resolved, the real one:
# in a container that runs systemd, without a network and with its own D-Bus,
# so that the host's DNS isn't touched. A node with the zone `internal` runs
# as weft@home; the lighthouse that answers for it, and the LAN's DNS
# server, are in a network namespace of the container's.
#
# Needs podman (no root), and once a network, to build the image:
#
#   cargo build --release
#   scripts/e2e/resolved.sh target/release/weft
set -e
HERE=$(dirname "$(realpath "$0")")

if [ "$1" != --inside ]; then
  BIN=$(realpath "$1")
  IMAGE=weft-resolved-test
  podman build -q -t $IMAGE - >/dev/null 2>&1 <<'IMAGE'
FROM docker.io/library/fedora:43
RUN dnf -y -q install --setopt=install_weak_deps=False systemd systemd-resolved iproute python3 \
  dbus-broker bind-utils && dnf clean all
CMD ["/sbin/init"]
IMAGE
  C=$(podman run -d --rm --systemd=always --privileged --network none \
    -v "$BIN:/usr/bin/weft:ro" -v "$HERE:/e2e:ro" \
    -v "$HERE/../../dist/systemd/weft@.service:/etc/systemd/system/weft@.service:ro" $IMAGE)
  trap 'podman kill $C >/dev/null' EXIT
  podman exec "$C" /e2e/resolved.sh --inside
  exit
fi

fail() {
  echo "FAIL: $*"
  journalctl --no-pager -n 40 -u 'weft@*' -u systemd-resolved
  resolvectl --no-pager
  cat /tmp/l.log
  exit 1
}
# until the command works
wait_for() {
  what=$1; shift
  for _ in $(seq 50); do "$@" >/dev/null 2>&1 && return; sleep 0.2; done
  fail "$what"
}
# NAME's IPv4 addresses, as programs get them, must be $2, within 12
# seconds (another DNS server is noticed after 5)
expect() {
  for _ in $(seq 40); do
    got=$(dig +short +tries=1 +time=5 "$1" A 2>&1 | sort -u | tr '\n' ' ')
    [ "$got" = "${2:+$2 }" ] && { echo "$1: $got"; return; }
    sleep 0.3
  done
  fail "$1: got \"$got\", want \"$2\" ($3)"
}

wait_for "systemd doesn't start" systemctl is-active dbus-broker.service
systemctl start systemd-resolved
umount /etc/resolv.conf 2>/dev/null || true
ln -sf ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf

# the LAN: 10.9.0.1 (its DNS server and the lighthouse), later 10.9.0.2
ip netns add lan
# not "ip netns exec", which can't mount /sys without root
lan() { nsenter --net=/run/netns/lan "$@"; }
ip link add lan0 type veth peer name eth0 netns lan
ip addr add 10.9.0.5/24 dev lan0
ip link set lan0 up
lan ip addr add 10.9.0.1/24 dev eth0
lan ip addr add 10.9.0.2/24 dev eth0
lan ip link set eth0 up
lan ip link set lo up
resolvectl dns lan0 10.9.0.1
resolvectl default-route lan0 yes
mkdir /tmp/w; cd /tmp/w
printf '192.0.2.1 www.example.com\n192.0.2.2 printer.internal\n192.0.2.3 big.internal\n' > names1
printf '192.0.2.11 www.example.com\n192.0.2.12 printer.internal\n' > names2
lan python3 -I /e2e/dnsd.py 10.9.0.1 53 names1 &
lan python3 -I /e2e/dnsd.py 10.9.0.2 53 names2 &

weft ca --unencrypted --name "e2e CA" >/dev/null
node() { # name, number
  weft keygen --out "$1" >/dev/null
  weft sign --ca-key ca.key --valid-for 1d --public-key "$1.pub" --name "$1" \
    --addresses "fd00::$2/64,10.42.0.$2/24" --hostnames "$1" >/dev/null
  cat > "$1.toml" <<CONF
listen = "[::]:$((4240 + $2))"
certificate = "/tmp/w/$1.crt"
key = "/tmp/w/$1.key"
ca = ["/tmp/w/ca.crt"]
# not enough of the limit for it in a container
lock_memory = false
local_api = "/run/weft/$1.sock"
report_interval = 1
CONF
}
node l 1
node home 2
node second 3
printf 'am_lighthouse = true\n[dns.serve]\nzone = "internal"\n' >> l.toml
mkdir -p /run/weft
lan weft run --config l.toml 2>/tmp/l.log &
for n in home second; do
  mkdir -p /etc/weft/$n
  # the unit has a /tmp of its own
  mkdir -p /etc/weft/$n/files
  cp $n.crt $n.key ca.crt /etc/weft/$n/files
  sed -i "s,/tmp/w,/etc/weft/$n/files," $n.toml
  printf 'lighthouses = ["fd00::1"]\n[hosts]\n"fd00::1" = ["10.9.0.1:4241"]\n' >> $n.toml
  cp $n.toml /etc/weft/$n/config.toml
done
zones() { # network, zones
  cp "$1.toml" new.toml
  [ -z "$2" ] || printf '[dns]\nresolver = true\n[[dns.forward]]\nzones = [%s]\nservers = [%s]\n' \
    "$2" '"fd00::1"' >> new.toml
  cp new.toml "/etc/weft/$1/config.toml"
}
zones home '"internal"'
expect www.example.com 192.0.2.1 "before"
expect home.internal "" "before"
systemctl start weft@home

expect home.internal 10.42.0.2 "from the lighthouse"
[ "$(getent ahostsv6 home.internal | cut -d' ' -f1 | sort -u)" = fd00::2 ] ||
  fail "no IPv6 through the C library: $(getent ahostsv6 home.internal)"
expect www.example.com 192.0.2.1 "not a zone's"
expect printer.internal 192.0.2.2 "the LAN's server knows it"
# too large for UDP: over TCP all the way
expect big.internal 192.0.2.3 "over TCP"
asked() { weft status dns --network home | sed -n "s/^  queries  *//p"; }
before=$(asked)
expect www.example.com 192.0.2.1 "again"
resolvectl flush-caches
expect www.example.com 192.0.2.1 "and not from the cache"
[ -n "$before" ] && [ "$(asked)" = "$before" ] || fail "Weft was asked for www.example.com"

echo "- another DNS server"
resolvectl dns lan0 10.9.0.2
resolvectl flush-caches
expect www.example.com 192.0.2.11 "the other server"
expect printer.internal 192.0.2.12 "the other server, through Weft"

echo "- systemd-resolved restarts"
systemctl restart systemd-resolved
resolvectl dns lan0 10.9.0.2
expect home.internal 10.42.0.2 "after its restart"

echo "- a second network"
zones second '"other"'
systemctl start weft@second
wait_for "no message about the second network" \
  sh -c 'journalctl -u weft@second | grep -q "Only one network per machine"'
systemctl is-active -q weft@second || fail "the second network doesn't run"
resolvectl flush-caches
expect home.internal 10.42.0.2 "with a second network"
# the first gives its zones up: a reload is enough for the second
zones home ""
systemctl reload weft@home
systemctl reload weft@second
resolvectl domain | grep -q '~other' || fail "the second network has no zones: $(resolvectl domain)"
zones second ""
systemctl reload weft@second
zones home '"internal"'
systemctl reload weft@home
[ "$(resolvectl domain | grep -c '~')" = 1 ] || fail "zones of the second network"
systemctl stop weft@second

echo "- other zones"
zones home '"home.arpa", "internal"'
systemctl reload weft@home
resolvectl domain | grep -q '~home.arpa' || fail "the new zone isn't there: $(resolvectl domain)"
zones home '"home.arpa"'
systemctl reload weft@home
resolvectl flush-caches
expect home.internal "" "its zone is gone"
zones home ""
systemctl reload weft@home
resolvectl domain | grep -q '~' && fail "zones are left: $(resolvectl domain)"
ip route show table all | grep -q 100.100.100.53 && fail "the resolver's route is left"
zones home '"internal"'
systemctl reload weft@home
resolvectl flush-caches
expect home.internal 10.42.0.2 "its zone is back"

echo "- killed"
systemctl kill -s KILL weft@home
systemctl stop weft@home
resolvectl domain | grep -q '~' && fail "zones are left: $(resolvectl domain)"
resolvectl flush-caches
expect www.example.com 192.0.2.11 "without Weft"
echo PASS
