#!/bin/sh
# End-to-end test of machines (docs/enrollment.md, "Machines"): the
# enrollment server with its own lighthouse in this shell's network
# namespace, and in child namespaces a machine M with a LAN behind it, a
# laptop P that isn't a machine, and a second machine N, connected to the
# same LAN. In the web interface's API, M gets a firewall rule and serves
# its LAN; within a poll (a minute), P reaches both, and N, which takes the
# route by itself, still reaches the LAN directly. Needs no root, only user
# namespaces, openssl and curl:
#
#   cargo build --release
#   cargo build --release --features server --bin weft-server
#   unshare -Urn scripts/e2e/machine.sh target/release/weft
#
# Prints what M's polls cost, if nft is there.
set -e
BIN=$(realpath "$1")
SERVER_BIN=$(realpath "${SERVER_BIN:-$(dirname "$BIN")/weft-server}")
WORK=$(mktemp -d)
# never the host's systemd-resolved
export PATH="$(dirname "$(realpath "$0")")/fake:$PATH"
cd "$WORK"
PIDS=
# also when something fails: the namespaces' processes hold our output open
trap 'kill $PIDS 2>/dev/null || true' EXIT
fail() { echo "FAIL: $*"; tail -n 15 ./*.log; exit 1; }

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout tls-ca.key \
  -out tls-ca.pem -days 2 -subj "/CN=e2e TLS CA" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout tls.key \
  -out tls.csr -subj "/CN=10.9.1.1" 2>/dev/null
printf "subjectAltName=IP:10.9.1.1,IP:10.9.2.1,IP:10.9.3.1\nbasicConstraints=CA:FALSE\n" > tls.ext
openssl x509 -req -in tls.csr -CA tls-ca.pem -CAkey tls-ca.key -CAcreateserial \
  -out tls.pem -days 2 -extfile tls.ext 2>/dev/null
export SSL_CERT_FILE="$WORK/tls-ca.pem"

"$BIN" ca --unencrypted --name "e2e CA" --out ca >/dev/null 2>&1
cat > server.toml <<CONF
url = "https://10.9.1.1:8443"
ca = "$WORK/ca.crt"
ca_key = "$WORK/ca.key"
networks = ["fd00::/64", "10.42.0.0/24"]
CONF
head -c 32 /dev/urandom | base64 > secret
"$SERVER_BIN" import --config server.toml --state "$WORK/server" --secret-file secret >/dev/null
export WEFT_SERVER_ADMIN="$WORK/server.sock"

# the namespaces: M, P and N, each on a link of its own to the server, and
# the LAN's host L, whose bridge M and N are connected to
for n in M P N L; do
  unshare -n sleep 1000 &
  eval "$n=$!"
  PIDS="$PIDS $!"
done
sleep 0.2
ns() { pid=$1; shift; nsenter -t "$pid" -n -- "$@"; }
ip link set lo up
sysctl -qw net.ipv4.ip_forward=1
i=1
for pid in $M $P $N; do
  ip link add s$i type veth peer name up0 netns "$pid"
  ip addr add 10.9.$i.1/24 dev s$i; ip link set s$i up
  ns "$pid" ip addr add 10.9.$i.2/24 dev up0
  ns "$pid" ip link set up0 up
  ns "$pid" ip link set lo up
  ns "$pid" ip route add 10.9.0.0/16 via 10.9.$i.1
  i=$((i + 1))
done
ns "$L" ip link add lan0 type bridge
ns "$L" ip addr add 192.168.77.2/24 dev lan0
ns "$L" ip link set lan0 up
ns "$M" ip link add lan0 type veth peer name m0 netns "$L"
ns "$M" ip addr add 192.168.77.1/24 dev lan0
ns "$N" ip link add lan0 type veth peer name n0 netns "$L"
ns "$N" ip addr add 192.168.77.3/24 dev lan0
for port in m0 n0; do ns "$L" ip link set $port master lan0 up; done
for pid in $M $N; do ns "$pid" ip link set lan0 up; done

"$SERVER_BIN" run --state "$WORK/server" --secret-file secret --listen 0.0.0.0:8443 \
  --tls-certificate tls.pem --tls-key tls.key --lighthouse \
  --lighthouse-endpoint 10.9.1.1:4242 --lighthouse-lock-memory false \
  --lighthouse-local-api "$WORK/lh.sock" 2>server.log &
PIDS="$PIDS $!"
for _ in $(seq 100); do [ -S server.sock ] && break; sleep 0.1; done

# who opens an invite for a machine has to agree to it
code() { "$SERVER_BIN" code "$@"; }
enroll() { pid=$1 state=$2; shift 2; ns "$pid" "$BIN" enroll --state "$WORK/$state" "$@"; }
code --name m --machine > m.invite
code --name p --groups admins > p.invite
code --name n --machine > n.invite
enroll "$M" m --yes < m.invite > enroll-m.log 2>&1 && fail "a machine without --machine"
grep -q -- "confirm that with --machine" enroll-m.log || fail "why --yes isn't enough"
enroll "$P" p --yes --machine < p.invite > enroll-p.log 2>&1 && fail "--machine for a device"
enroll "$M" m --yes --machine < m.invite > enroll-m.log 2>&1 || fail "enrolling the machine"
enroll "$P" p --yes < p.invite > enroll-p.log 2>&1 || fail "enrolling the laptop"
enroll "$N" n --yes --machine < n.invite > enroll-n.log 2>&1 || fail "enrolling the second machine"
grep -q "^machine = true" m/accepted.toml || fail "no agreement stored"
[ ! -e p/accepted.toml ] || ! grep -q "^machine = true" p/accepted.toml || fail "the laptop agreed to something"

for n in m p n; do
  cat > $n.toml <<CONF
listen = "[::]:4242"
enrollment = "$WORK/$n"
tun_name = "weft0"
# no CAP_IPC_LOCK in the user namespace, and too little memlock limit
lock_memory = false
local_api = "$WORK/$n.sock"
CONF
done
cat >> m.toml <<CONF

[[inbound]]
proto = "tcp"
port = 3333
CONF
if command -v nft >/dev/null; then
  ns "$M" nft -f - 2>nft.log <<CONF && NFT=1 || true
table inet count {
  counter polls { }
  chain in { type filter hook input priority 0; tcp sport 8443 counter name polls; }
  chain out { type filter hook output priority 0; tcp dport 8443 counter name polls; }
}
CONF
fi

# TCP servers that say who they are
serve() { # namespace, address, port, what
  ns "$1" python3 -I -c '
import socket, sys
s = socket.create_server((sys.argv[1], int(sys.argv[2])), family=socket.AF_INET)
while True:
    c, _ = s.accept(); c.sendall(sys.argv[3].encode()); c.close()' "$2" "$3" "$4" &
  PIDS="$PIDS $!"
}
serve "$M" 0.0.0.0 2222 machine
serve "$M" 0.0.0.0 3333 machine-own
serve "$L" 192.168.77.2 80 lan
ask() { # namespace, address, port
  ns "$1" python3 -I -c '
import socket, sys
s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=1)
print(s.recv(99).decode())' "$2" "$3" 2>/dev/null || true
}
for n in M P N; do
  eval "pid=\$$n"
  f=$(echo $n | tr MPN mpn)
  nsenter -t "$pid" -n -- "$BIN" run --config "$f.toml" 2>"$f.log" &
  PIDS="$PIDS $!"
done
address() { "$BIN" print "$1/bundle" >/dev/null; ns "$2" ip -4 -o addr show weft0 | sed 's/.*inet \([0-9.]*\).*/\1/'; }
for _ in $(seq 50); do ns "$N" ip -4 -o addr show weft0 2>/dev/null | grep -q inet && break; sleep 0.1; done
MADDR=$(address m "$M")
for _ in $(seq 20); do [ "$(ask "$P" "$MADDR" 3333)" = machine-own ] && break; sleep 0.5; done
[ "$(ask "$P" "$MADDR" 3333)" = machine-own ] || fail "the machine's own rule"
[ -z "$(ask "$P" "$MADDR" 2222)" ] || fail "an open port without a rule"
ns "$M" "$BIN" status --local-api "$WORK/m.sock" | grep -q "a machine: that server manages" ||
  fail "weft status doesn't say it's a machine"

# the web interface's API
ORIGIN=https://10.9.1.1:8443
LINK=$("$SERVER_BIN" login --name e2e)
curl -s --cacert tls-ca.pem -D web.head -o /dev/null -H "Origin: $ORIGIN" \
  -H "Content-Type: application/json" --data "{\"token\": \"${LINK#*#}\"}" "$ORIGIN/admin/api/login"
COOKIE=$(sed -n 's/^Set-Cookie: \([^;]*\);.*/\1/p' web.head | tr -d '\r')
api() { # path, [JSON to post]
  if [ $# = 1 ]; then
    curl -s --cacert tls-ca.pem -H "Cookie: $COOKIE" "$ORIGIN/admin/api/$1"
  else
    curl -s --cacert tls-ca.pem -H "Cookie: $COOKIE" -H "Origin: $ORIGIN" -H "X-CSRF-Token: $CSRF" \
      -H "Content-Type: application/json" --data "$2" "$ORIGIN/admin/api/$1"
  fi
}
CSRF=$(api session | sed 's/.*"csrf":"\([^"]*\)".*/\1/')
id() { api devices | python3 -I -c '
import json, sys
print(next(d["id"] for d in json.load(sys.stdin)["devices"] if d["name"] == sys.argv[1]))' "$1"; }
RULE='[{"proto": "tcp", "ports": "2222", "groups": ["admins"], "cidrs": []}]'
ROUTE='{"routes": [{"prefix": "192.168.77.0/24", "groups": [], "gateway": "'
api devices/rules "{\"id\": \"$(id p)\", \"rules\": $RULE}" | grep -q error || fail "rules for a device"
api routes "$ROUTE$(id p)\"}]}" | grep -q error || fail "a route through a device"
[ "$(api devices/rules "{\"id\": \"$(id m)\", \"rules\": $RULE}")" = "{}" ] || fail "setting the rules"
[ "$(api routes "$ROUTE$(id m)\"}]}")" = "{}" ] || fail "setting the route"
"$SERVER_BIN" audit | grep -q "e2e set m's firewall rules: tcp 2222 from admins" || fail "no audit entry"

echo "waiting for the machine's next poll (a minute)"
START=$(date +%s)
for _ in $(seq 160); do
  [ "$(ask "$P" "$MADDR" 2222)" = machine ] && break
  sleep 0.5
done
[ "$(ask "$P" "$MADDR" 2222)" = machine ] || fail "no rule from the server after $(($(date +%s) - START)) s"
echo "the rule took effect after $(($(date +%s) - START)) s"

# the LAN behind it: the laptop's user accepts the route
ns "$P" "$BIN" refresh --local-api "$WORK/p.sock" > refresh.log 2>&1 || fail "weft refresh"
# (the node may still be taking the new configuration)
for _ in $(seq 20); do
  ns "$P" "$BIN" accept 192.168.77.0/24 --local-api "$WORK/p.sock" > accept.log 2>&1 && break
  sleep 0.2
done
for _ in $(seq 20); do [ "$(ask "$P" 192.168.77.2 80)" = lan ] && break; sleep 0.5; done
[ "$(ask "$P" 192.168.77.2 80)" = lan ] || fail "the LAN isn't served"

# the second machine took the route by itself, but uses its own link
for _ in $(seq 160); do grep -q "192.168.77.0/24 dev weft0" routes.log 2>/dev/null && break
  ns "$N" ip route > routes.log; sleep 0.5; done
grep -q "192.168.77.0/24 dev weft0.*metric" routes.log || fail "the second machine has no route"
ns "$N" ip route get 192.168.77.2 | grep -q "dev lan0" || fail "the route took its LAN over"
[ "$(ask "$N" 192.168.77.2 80)" = lan ] || fail "the second machine lost its LAN"
# and M, its gateway, doesn't route it through itself
ns "$M" ip route | grep -q "192.168.77.0/24 dev weft0" && fail "the gateway got its own route"

if [ -n "$NFT" ]; then
  count() { ns "$M" nft list counter inet count polls | sed -n 's/.*bytes \([0-9]*\).*/\1/p'; }
  # a poll with nothing new; the first one after a bundle confirms it
  BEFORE=$(count)
  for _ in $(seq 160); do [ "$(count)" != "$BEFORE" ] && break; sleep 0.5; done
  sleep 1
  echo "a poll without news: $(($(count) - BEFORE)) bytes, both ways"
  api devices | python3 -I -c '
import json, sys
sys.exit(not next(d["up_to_date"] for d in json.load(sys.stdin)["devices"] if d["name"] == "m"))' ||
    fail "the machine isn't shown as up to date"
fi
grep -i "panic" ./*.log && fail "a panic"
echo PASS
