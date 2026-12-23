#!/bin/sh
# End-to-end test of the DNS zones with the real NetworkManager and without
# systemd-resolved, with the systemd unit: in a container that runs systemd,
# without a network and with its own D-Bus, as resolved.sh. NetworkManager
# writes /etc/resolv.conf itself first; then it runs a dnsmasq that programs
# ask (dns=dnsmasq), and which only asks Weft for the zones' names.
#
# Needs podman (no root), and once a network, to build the image:
#
#   cargo build --release
#   scripts/e2e/networkmanager.sh target/release/weft
set -e
HERE=$(dirname "$(realpath "$0")")

if [ "$1" != --inside ]; then
  BIN=$(realpath "$1")
  IMAGE=weft-networkmanager-test
  podman build -q -t $IMAGE - >/dev/null 2>&1 <<'IMAGE'
FROM docker.io/library/fedora:43
RUN dnf -y -q install --setopt=install_weak_deps=False systemd NetworkManager dnsmasq iproute \
  python3 dbus-broker bind-utils && dnf -y -q remove systemd-resolved || true
RUN test ! -e /usr/lib/systemd/systemd-resolved || rm /usr/lib/systemd/systemd-resolved
CMD ["/sbin/init"]
IMAGE
  C=$(podman run -d --rm --systemd=always --privileged --network none \
    -v "$BIN:/usr/bin/weft:ro" -v "$HERE:/e2e:ro" \
    -v "$HERE/../../dist/systemd/weft@.service:/etc/systemd/system/weft@.service:ro" $IMAGE)
  trap 'podman kill $C >/dev/null' EXIT
  podman exec "$C" /e2e/networkmanager.sh --inside
  exit
fi

CONF=/etc/resolv.conf
fail() {
  echo "FAIL: $*"
  journalctl --no-pager -n 60 -u 'weft@*' -u NetworkManager
  nmcli --terse device show lan0
  ls -l /etc/resolv.conf*; cat $CONF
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
FILE=$CONF
ours() { grep -qs "^# weft: " $FILE; }
queries() { weft status dns --network home | sed -n 's/^ *queries  *\([0-9]*\).*/\1/p'; }

wait_for "systemd doesn't start" systemctl is-active dbus-broker.service
umount $CONF 2>/dev/null || true
rm -f $CONF
sed -i 's/^hosts:.*/hosts: files dns/' "$(realpath /etc/nsswitch.conf)"
ip netns add lan
lan() { nsenter --net=/run/netns/lan "$@"; }
ip link add lan0 type veth peer name eth0 netns lan
lan ip addr add 10.9.0.1/24 dev eth0
lan ip addr add 10.9.0.2/24 dev eth0
lan ip link set eth0 up
lan ip link set lo up
mkdir /tmp/w; cd /tmp/w
printf '192.0.2.1 www.example.com\n192.0.2.2 printer.internal\n' > names1
printf '192.0.2.11 www.example.com\n192.0.2.12 printer.internal\n' > names2
lan python3 -I /e2e/dnsd.py 10.9.0.1 53 names1 &
lan python3 -I /e2e/dnsd.py 10.9.0.2 53 names2 &
systemctl start NetworkManager
nmcli device set lan0 managed yes
nmcli connection add type ethernet ifname lan0 con-name lan ipv4.method manual \
  ipv4.addresses 10.9.0.5/24 ipv4.gateway 10.9.0.1 ipv4.dns 10.9.0.1 ipv6.method disabled >/dev/null
nmcli connection up lan >/dev/null
wait_for "NetworkManager doesn't write resolv.conf" grep -q 10.9.0.1 $CONF

weft ca --unencrypted --name "e2e CA" >/dev/null
for n in l home; do
  if [ $n = l ]; then i=1; else i=2; fi
  weft keygen --out $n >/dev/null
  weft sign --ca-key ca.key --valid-for 1d --public-key $n.pub --name $n \
    --addresses "fd00::$i/64,10.42.0.$i/24" --hostnames $n >/dev/null
done
base() {
  printf 'certificate = "%s/%s.crt"\nkey = "%s/%s.key"\nca = ["%s/ca.crt"]\n' $1 $2 $1 $2 $1
  printf 'lock_memory = false\nreport_interval = 1\nlocal_api = "/run/weft/%s.sock"\n' $2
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

round() { # the local server's address, if there is one
  nmcli connection modify lan ipv4.dns 10.9.0.1
  nmcli connection up lan >/dev/null
  wait_for "NetworkManager's settings" grep -q "nameserver ${1:-10.9.0.1}" $CONF
  expect www.example.com 192.0.2.1 "before"
  systemctl start weft@home
  expect home.internal 10.42.0.2 "from the lighthouse"
  expect www.example.com 192.0.2.1 "not a zone's"
  expect printer.internal 192.0.2.2 "the LAN's server knows it"
  echo "- another network"
  nmcli connection modify lan ipv4.dns 10.9.0.2
  nmcli connection up lan >/dev/null
  expect www.example.com 192.0.2.11 "the other server"
  expect printer.internal 192.0.2.12 "the other server, through Weft"
  expect home.internal 10.42.0.2 "still"
  wait_for "not ours" ours
  echo "- stopped"
  systemctl stop weft@home
  ours && fail "not restored"
  expect www.example.com 192.0.2.11 "without Weft"
  echo "- killed"
  systemctl start weft@home
  expect home.internal 10.42.0.2 "to be killed"
  systemctl kill -s KILL weft@home
  systemctl stop weft@home
  ours && fail "not restored after it was killed"
  expect www.example.com 192.0.2.11 "after it was killed"
}
echo "- NetworkManager alone"
round ""
echo "- NetworkManager with dnsmasq"
printf '[main]\ndns=dnsmasq\n' > /etc/NetworkManager/conf.d/dnsmasq.conf
systemctl restart NetworkManager
FILE=/etc/NetworkManager/dnsmasq.d/weft.conf
# in the way NetworkManager puts it there
[ -d /etc/NetworkManager/dnsmasq.d ] || fail "no directory for dnsmasq's settings"
round 127.0.0.1
[ ! -e $FILE ] || fail "our file is left"
systemctl start weft@home
expect home.internal 10.42.0.2 "with dnsmasq"
grep -q "^nameserver 127" $CONF || fail "resolv.conf was changed"
before=$(queries)
expect www.example.com 192.0.2.11 "not a zone's"
[ -n "$before" ] && [ "$(queries)" = "$before" ] || fail "Weft was asked for a name outside its zones"
systemctl stop weft@home
echo PASS
