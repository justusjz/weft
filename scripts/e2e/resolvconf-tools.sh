#!/bin/sh
# End-to-end test of the DNS zones where resolvconf writes /etc/resolv.conf:
# openresolv, then Debian's. Each in a container that runs systemd, without
# a network, as networkmanager.sh, with the systemd unit.
#
# Needs podman (no root), and once a network, to build the images:
#
#   cargo build --release
#   scripts/e2e/resolvconf-tools.sh target/release/weft
set -e
HERE=$(dirname "$(realpath "$0")")

if [ "$1" != --inside ]; then
  BIN=$(realpath "$1")
  C=
  trap '[ -z "$C" ] || podman kill "$C" >/dev/null' EXIT
  for tool in openresolv resolvconf; do
    IMAGE=weft-$tool-test
    # Debian's can't be set up here (the build has a file mounted at
    # /etc/resolv.conf), but is installed
    podman build -q -t $IMAGE - >/dev/null <<IMAGE
FROM docker.io/library/debian:${DEBIAN:-13}
RUN apt-get update -q && apt-get install -qy --no-install-recommends systemd systemd-sysv dbus \
  iproute2 python3 procps && (apt-get install -qy --no-install-recommends $tool || true) && \
  command -v resolvconf
CMD ["/sbin/init"]
IMAGE
    echo "=== $tool"
    C=$(podman run -d --rm --systemd=always --privileged --network none \
      -v "$BIN:/usr/bin/weft:ro" -v "$HERE:/e2e:ro" \
      -v "$HERE/../../dist/systemd/weft@.service:/etc/systemd/system/weft@.service:ro" $IMAGE)
    podman exec "$C" /e2e/resolvconf-tools.sh --inside $tool
    podman kill "$C" >/dev/null
    C=
  done
  exit
fi

TOOL=$2
CONF=/etc/resolv.conf
fail() {
  echo "FAIL: $*"
  journalctl --no-pager -n 60 -u 'weft@*'
  resolvconf -l
  ls -l /etc/resolv.conf* /run/resolvconf; cat $CONF
  exit 1
}
wait_for() {
  what=$1; shift
  for _ in $(seq 50); do "$@" >/dev/null 2>&1 && return; sleep 0.2; done
  fail "$what"
}
expect() {
  for _ in $(seq 40); do
    got=$(getent ahostsv4 "$1" | cut -d' ' -f1 | sort -u | tr '\n' ' ') || true
    [ "$got" = "${2:+$2 }" ] && { echo "$1: ${got:-(none)}"; return; }
    sleep 0.3
  done
  fail "$1: got \"$got\", want \"$2\" ($3)"
}
# as a DHCP client does
lease() { printf 'nameserver %s\nsearch lan\n' "$1" | resolvconf -a lan0.dhcp; }
# with resolvconf, not in its place
OURS="^# weft: weft-home \|^# resolv.conf from lo\.weft\.[0-9]*\.weft-home$"
registered() {
  resolvconf -l | grep -q "$OURS" || fail "resolvconf doesn't have it"
  [ ! -e $CONF.before-weft ] || fail "the file was replaced"
}
nothing_left() {
  ! resolvconf -l | grep -q "$OURS" || fail "resolvconf still has it"
  ! grep -q "^# weft: \|100.100.100.53" $CONF || fail "still in the file"
  [ ! -e $CONF.before-weft ] || fail "the backup is left"
}

wait_for "systemd doesn't start" systemctl start dbus.service
umount $CONF 2>/dev/null || true
if [ $TOOL = resolvconf ]; then
  mkdir -p /run/resolvconf/interface
  resolvconf --enable-updates
  ln -sf /run/resolvconf/resolv.conf $CONF
  # what was in the container's file
  : > /etc/resolvconf/resolv.conf.d/tail
  : > /etc/resolvconf/resolv.conf.d/original
  resolvconf -d original.resolvconf
else
  : > $CONF
  resolvconf -u
fi
sed -i 's/^hosts:.*/hosts: files dns/' /etc/nsswitch.conf
ip netns add lan
lan() { nsenter --net=/run/netns/lan "$@"; }
ip link add lan0 type veth peer name eth0 netns lan
ip addr add 10.9.0.5/24 dev lan0
ip link set lan0 up
lan ip addr add 10.9.0.1/24 dev eth0
lan ip addr add 10.9.0.2/24 dev eth0
lan ip link set eth0 up
lan ip link set lo up
mkdir /tmp/w; cd /tmp/w
printf '192.0.2.1 www.example.com\n192.0.2.2 printer.internal\n192.0.2.4 host.lan\n' > names1
printf '192.0.2.11 www.example.com\n192.0.2.12 printer.internal\n192.0.2.14 host.lan\n' > names2
lan python3 -I /e2e/dnsd.py 10.9.0.1 53 names1 &
lan python3 -I /e2e/dnsd.py 10.9.0.2 53 names2 &

weft ca --unencrypted --name "e2e CA" >/dev/null
for n in l home; do
  if [ $n = l ]; then i=1; else i=2; fi
  weft keygen --out $n >/dev/null
  weft sign --ca-key ca.key --valid-for 1d --public-key $n.pub --name $n \
    --addresses "fd00::$i/64,10.42.0.$i/24" --hostnames $n >/dev/null
done
base() {
  printf 'certificate = "%s/%s.crt"\nkey = "%s/%s.key"\nca = ["%s/ca.crt"]\n' $1 $2 $1 $2 $1
  printf 'lock_memory = false\nreport_interval = 1\ntun_name = "weft-%s"\n' $2
  printf 'local_api = "/run/weft/%s.sock"\n' $2
}
mkdir -p /run/weft /etc/weft/home/files
cp home.crt home.key ca.crt /etc/weft/home/files
{ echo 'listen = "[::]:4241"'; base /tmp/w l
  printf 'am_lighthouse = true\n[dns.serve]\nzone = "internal"\n'; } > l.toml
{ echo 'listen = "[::]:4242"'; base /etc/weft/home/files home
  printf 'lighthouses = ["fd00::1"]\n[hosts]\n"fd00::1" = ["10.9.0.1:4241"]\n'
  printf '[dns]\nresolver = true\n[[dns.forward]]\nzones = ["internal"]\nservers = ["fd00::1"]\n'
} > /etc/weft/home/config.toml
lan weft run --config l.toml 2>/tmp/l.log &

lease 10.9.0.1
expect www.example.com 192.0.2.1 "before"
cp $CONF before
systemctl start weft@home
expect home.internal 10.42.0.2 "from the lighthouse"
expect www.example.com 192.0.2.1 "not a zone's"
expect printer.internal 192.0.2.2 "the LAN's server knows it"
expect host 192.0.2.4 "with the search domain"
registered
echo "- another network"
lease 10.9.0.2
expect www.example.com 192.0.2.11 "the other server"
expect printer.internal 192.0.2.12 "the other server, through Weft"
expect home.internal 10.42.0.2 "still"
registered
echo "- stopped"
lease 10.9.0.1
systemctl stop weft@home
nothing_left
cmp before $CONF || fail "not as before"
echo "- killed"
systemctl start weft@home
expect home.internal 10.42.0.2 "to be killed"
registered
systemctl kill -s KILL weft@home
systemctl stop weft@home
nothing_left
cmp before $CONF || fail "not as before, killed"
echo "- the administrator has a server that comes first: in its place, then"
if [ $TOOL = resolvconf ]; then
  echo "nameserver 10.9.0.1" > /etc/resolvconf/resolv.conf.d/head
  resolvconf -u
else
  echo "name_servers=10.9.0.1" >> /etc/resolvconf.conf
  resolvconf -u
fi
cp $CONF before
systemctl start weft@home
expect home.internal 10.42.0.2 "in resolvconf's place"
expect www.example.com 192.0.2.1 "in resolvconf's place"
[ -e $CONF.before-weft ] || [ -L $CONF.before-weft ] || fail "no backup"
systemctl stop weft@home
nothing_left
cmp before $CONF || fail "not as before, replaced"
echo PASS
