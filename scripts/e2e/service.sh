#!/bin/sh
# End-to-end test of the service behind the desktop app, with systemd and
# polkit, in a container without a network: users ask it as the app does
# (service_request.py). It joins a network at a weft-server and connects
# it, for whoever may, and nobody else.
#
# Needs podman (no root), and once a network, to build the image:
#
#   cargo build --release
#   cargo build --release --features server --bin weft-server
#   scripts/e2e/service.sh target/release/weft
set -e
HERE=$(dirname "$(realpath "$0")")

if [ "$1" != --inside ]; then
  BIN=$(realpath "$1")
  IMAGE=weft-service-test
  podman build -q -t $IMAGE - >/dev/null 2>&1 <<'IMAGE'
FROM docker.io/library/fedora:43
RUN dnf -y -q install --setopt=install_weak_deps=False systemd util-linux iproute python3 \
  iputils openssl dbus-broker polkit && dnf clean all
RUN useradd -m alice && useradd -m bob
CMD ["/sbin/init"]
IMAGE
  DIST=$HERE/../../dist
  C=$(podman run -d --rm --systemd=always --privileged --network none \
    -v "$BIN:/usr/bin/weft:ro" -v "$HERE:/e2e:ro" \
    -v "$(dirname "$BIN")/weft-server:/usr/bin/weft-server:ro" \
    -v "$DIST/systemd/weft@.service:/etc/systemd/system/weft@.service:ro" \
    -v "$DIST/systemd/weft-service.service:/etc/systemd/system/weft-service.service:ro" \
    -v "$DIST/linux/dev.nefario.weft.policy:/usr/share/polkit-1/actions/dev.nefario.weft.policy:ro" \
    $IMAGE)
  trap 'podman kill $C >/dev/null' EXIT
  podman exec "$C" /e2e/service.sh --inside
  exit
fi

fail() {
  echo "FAIL: $*"
  tail -5 /tmp/w/server.log
  journalctl --no-pager -n 40 -u 'weft@*' -u weft-service -u polkit
  exit 1
}
wait_for() {
  what=$1; shift
  for _ in $(seq 100); do "$@" >/dev/null 2>&1 && return; sleep 0.2; done
  fail "$what"
}
# USER asks: a program of theirs, as the app is one
ask() { u=$1; shift; setpriv --reuid "$u" --regid "$u" --init-groups python3 -I /e2e/service_request.py "$@"; }
# and must get this
expect() { # user, request, expression, want
  got=$(ask "$1" "$2" "$3" || true)
  [ "$got" = "$4" ] || fail "$1 $2: $3 is \"$got\", want \"$4\" ($(ask "$1" "$2" || true))"
}
NETWORKS='{"command": "networks"}'

wait_for "systemd doesn't start" systemctl is-active dbus-broker.service
systemctl start polkit
mkdir /tmp/w; cd /tmp/w

# the enrollment server and its lighthouse, elsewhere: 10.9.0.1
ip netns add lan
lan() { nsenter --net=/run/netns/lan "$@"; }
ip link add lan0 type veth peer name eth0 netns lan
ip addr add 10.9.0.5/24 dev lan0
ip link set lan0 up
lan ip addr add 10.9.0.1/24 dev eth0
lan ip link set eth0 up
lan ip link set lo up
ec() { openssl req "$@" -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes 2>/dev/null; }
ec -x509 -keyout tls-ca.key -out tls-ca.pem -days 2 -subj "/CN=e2e TLS CA"
ec -keyout tls.key -out tls.csr -subj "/CN=10.9.0.1"
printf 'subjectAltName=IP:10.9.0.1\nbasicConstraints=CA:FALSE\n' > tls.ext
openssl x509 -req -in tls.csr -CA tls-ca.pem -CAkey tls-ca.key -CAcreateserial -out tls.pem \
  -days 2 -extfile tls.ext 2>/dev/null
weft ca --unencrypted --name "e2e CA" --out ca >/dev/null 2>&1
cat > server.toml <<'CONF'
url = "https://10.9.0.1:8443"
listen = "10.9.0.1:8443"
tls_certificate = "/tmp/w/tls.pem"
tls_key = "/tmp/w/tls.key"
ca = "/tmp/w/ca.crt"
ca_key = "/tmp/w/ca.key"
state = "/tmp/w/server"
admin = "/tmp/w/server.sock"
networks = ["fd00::/64", "10.42.0.0/24"]
certificate_lifetime = "1d"
poll_interval = "1h"

[[routes]]
prefix = "10.77.0.0/16"
groups = ["staff"]
CONF
head -c 32 /dev/urandom | base64 > secret
weft-server import --config server.toml --state /tmp/w/server --secret-file secret
export WEFT_SERVER_ADMIN=/tmp/w/server.sock
lan weft-server run --state /tmp/w/server --secret-file secret --listen 10.9.0.1:8443 \
  --tls-certificate tls.pem --tls-key tls.key --lighthouse --lighthouse-endpoint 10.9.0.1:4242 \
  --lighthouse-lock-memory false --lighthouse-local-api /tmp/w/lh.sock 2>server.log &
wait_for "the server doesn't start" test -S server.sock
cp tls-ca.pem /etc/weft-tls-ca.pem
for unit in weft-service.service weft@.service; do
  mkdir -p /etc/systemd/system/$unit.d
  printf '[Service]\nEnvironment=SSL_CERT_FILE=/etc/weft-tls-ca.pem\n' > /etc/systemd/system/$unit.d/ca.conf
done
systemd-analyze verify /etc/systemd/system/weft-service.service || fail "the unit has mistakes"
systemctl daemon-reload
systemctl start weft-service
wait_for "no socket" test -S /run/weft-service/service.sock

echo "- who may what"
# nobody sits at this computer, and nobody was allowed anything
expect alice "$NETWORKS" 'r.get("denied")' True
expect alice '{"command": "import", "label": "x", "text": ""}' 'r.get("denied")' True
expect root "$NETWORKS" 'r["networks"]["manage"], n' "(True, {})"
# polkit decides who uses it, as for who's logged in at the computer
cat > /etc/polkit-1/rules.d/10-test.rules <<'RULES'
polkit.addRule(function(action, subject) {
  if (action.id == "dev.nefario.weft.use" && subject.user == "bob") return polkit.Result.YES;
});
RULES
systemctl restart polkit
sleep 5
expect bob "$NETWORKS" 'r["networks"]["manage"], r["networks"]["unlock"]' "(False, True)"
expect bob '{"command": "join", "invite": "x"}' 'r.get("denied")' True
expect bob '{"command": "unlock"}' 'r.get("denied")' True
expect alice "$NETWORKS" 'r.get("denied")' True
weft service allow alice
weft service users | grep -q '^alice ' || fail "alice isn't in the list"
expect alice "$NETWORKS" 'r["networks"]["manage"]' True
expect alice '{"command": "import", "label": "x", "text": ""}' 'r.get("denied")' True

echo "- join"
invite=$(weft-server code --name laptop --groups staff 2>/dev/null | grep -o 'weft://[^ ]*' | head -1)
[ -n "$invite" ] || fail "no invite: $(weft-server code --name x --groups staff 2>&1)"
expect alice "{\"command\": \"join\", \"invite\": \"$invite\"}" 'r["join"]' \
  "{'step': 'done', 'network': 'e2e-ca'}"
expect alice "$NETWORKS" 'n["e2e-ca"]["state"], n["e2e-ca"]["removable"], n["e2e-ca"]["groups"]' \
  "('stopped', True, ['staff'])"
expect alice "$NETWORKS" '[(x["prefix"], x["state"]) for x in n["e2e-ca"]["enrollment"]["routes"]]' \
  "[('10.77.0.0/16', 'undecided')]"
[ "$(stat -c %a /var/lib/weft/e2e-ca)" = 700 ] || fail "others may read the network's directory"

echo "- a network that can't start says why"
CONFIG=/var/lib/weft/e2e-ca/config.toml
cp -p $CONFIG config.before
sed -i "s/^listen = .*/listen = '203.0.113.1:4242'/" $CONFIG
expect alice '{"command": "connect", "network": "e2e-ca"}' 'r["ok"]' True
failed() { ask bob "$NETWORKS" 'n["e2e-ca"]["state"], n["e2e-ca"].get("error")' | grep "'failed', '.*assign"; }
wait_for "no error" failed
expect alice '{"command": "disconnect", "network": "e2e-ca"}' 'r["ok"]' True
cat config.before > $CONFIG

echo "- connect: bob may, too"
expect bob '{"command": "connect", "network": "e2e-ca"}' 'r["ok"]' True
connected() { [ "$(ask bob "$NETWORKS" 'n["e2e-ca"]["state"]')" = connected ]; }
wait_for "it doesn't connect" connected
wait_for "no lighthouse" ping -c1 -W1 fd00::1
[ "$(systemctl is-enabled weft@e2e-ca)" = enabled ] || fail "it won't start with the computer"
expect bob '{"command": "status", "network": "e2e-ca"}' '[p["state"] for p in r["status"]["peers"]]' "['up']"
expect bob '{"command": "log", "network": "e2e-ca"}' '" INFO started " in r["log"]' True
expect bob '{"command": "refresh", "network": "e2e-ca"}' 'r["ok"]' True

echo "- change it"
DECIDE='{"command": "decide", "network": "e2e-ca", "offers": ["10.77.0.0/16"], "accept": '
expect bob "$DECIDE true}" 'r.get("denied")' True
expect alice "$DECIDE true}" 'r["ok"]' True
wait_for "no route" sh -c 'ip route show table all | grep -q 10.77.0.0/16'
expect alice "$DECIDE false}" 'r["ok"]' True
RULE='{"proto": "tcp", "port": "8080", "groups": ["staff"]}'
expect alice '{"command": "add_rule", "network": "e2e-ca", "proto": "tcp", "port": "99999"}' 'r["ok"]' False
expect alice '{"command": "add_rule", "network": "e2e-ca", "proto": "tcp", "port": "8080", "groups": "staff"}' \
  'r["ok"]' True
expect alice "$NETWORKS" '[(x["proto"], x["port"]) for x in n["e2e-ca"]["inbound"]][-1]' "('tcp', '8080')"
index=$(ask alice "$NETWORKS" 'len(n["e2e-ca"]["inbound"]) - 1')
expect alice "{\"command\": \"remove_rule\", \"network\": \"e2e-ca\", \"index\": 7, \"rule\": $RULE}" 'r["ok"]' False
expect alice "{\"command\": \"remove_rule\", \"network\": \"e2e-ca\", \"index\": $index, \"rule\": $RULE}" 'r["ok"]' True
expect alice '{"command": "rename", "network": "e2e-ca", "label": "Büro"}' 'r["ok"]' True
expect alice "$NETWORKS" 'n["e2e-ca"]["label"]' "Büro"
connected || fail "it isn't connected anymore"

echo "- names aren't paths"
for name in ../e2e-ca -x 'a b' e2e-ca/..; do
  expect alice "{\"command\": \"delete\", \"network\": \"$name\"}" 'r["ok"]' False
done

echo "- the service restarts: the network doesn't"
pid=$(systemctl show -P MainPID weft@e2e-ca)
systemctl restart weft-service
wait_for "no socket" ask bob "$NETWORKS"
[ "$(systemctl show -P MainPID weft@e2e-ca)" = "$pid" ] || fail "the network was restarted"

echo "- disconnect, delete"
expect bob '{"command": "delete", "network": "e2e-ca"}' 'r.get("denied")' True
expect bob '{"command": "disconnect", "network": "e2e-ca"}' 'r["ok"]' True
expect bob "$NETWORKS" 'n["e2e-ca"]["state"], n["e2e-ca"]["autostart"]' "('stopped', False)"
expect alice '{"command": "delete", "network": "e2e-ca"}' 'r["ok"]' True
expect alice "$NETWORKS" 'n' "{}"
[ ! -e /var/lib/weft/e2e-ca ] || fail "its key is left"
weft service deny alice
expect alice "$NETWORKS" 'r.get("denied")' True

echo "- nonsense"
expect bob '{"command": "nothing"}' 'r["ok"]' False
expect bob "{\"command\": \"log\", \"network\": \"$(head -c 3000 /dev/zero | tr '\0' x)\"}" 'r["ok"]' False
echo PASS
