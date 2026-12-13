#!/bin/sh
# End-to-end test of the enrollment protocol: a CA, the reference server
# (HTTPS with a test TLS CA), a lighthouse configured by hand, and a device
# that enrolls with an enrollment code and runs from its state directory.
# The lighthouse and the server are in namespace A, the device in B,
# connected by a veth pair. Needs no root, only user namespaces, and
# openssl for the test TLS certificates:
#
#   cargo build --release
#   unshare -Urn scripts/e2e/enroll.sh target/release/weft
#
# With SERVER_NAME set, the server is reached by that name, from a hosts
# file mounted over /etc/hosts (needs a mount namespace: unshare -Urnm).
set -e
BIN=$(realpath "$1")
WORK=$(mktemp -d)
cd "$WORK"

HOST=10.9.0.1
SAN=IP:10.9.0.1
if [ -n "$SERVER_NAME" ]; then
  printf "127.0.0.1 localhost\n10.9.0.1 %s\n" "$SERVER_NAME" > hosts
  mount --bind hosts /etc/hosts
  # weft enroll uses the C library: only the file (systemd-resolved, if
  # nsswitch.conf asks it, wouldn't see it)
  echo "hosts: files" > nsswitch.conf
  mount --bind nsswitch.conf /etc/nsswitch.conf
  HOST=$SERVER_NAME
  SAN="DNS:$SERVER_NAME,IP:10.9.0.1"
fi

# TLS for the server at 10.9.0.1, from a test CA the device trusts
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout tls-ca.key \
  -out tls-ca.pem -days 2 -subj "/CN=e2e TLS CA" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout tls.key \
  -out tls.csr -subj "/CN=10.9.0.1" 2>/dev/null
printf "subjectAltName=%s\nbasicConstraints=CA:FALSE\n" "$SAN" > tls.ext
openssl x509 -req -in tls.csr -CA tls-ca.pem -CAkey tls-ca.key -CAcreateserial \
  -out tls.pem -days 2 -extfile tls.ext 2>/dev/null
export SSL_CERT_FILE="$WORK/tls-ca.pem"

"$BIN" ca --unencrypted --name "e2e CA" --out ca >/dev/null 2>&1
"$BIN" keygen --out lh >/dev/null
"$BIN" sign --ca-key ca.key --valid-for 1d --public-key lh.pub --name lighthouse --out lh \
  --addresses fd00::1/64,10.42.0.1/24 --groups infra >/dev/null 2>&1

cat > server.toml <<CONF
url = "https://$HOST:8443"
listen = "10.9.0.1:8443"
tls_certificate = "$WORK/tls.pem"
tls_key = "$WORK/tls.key"
ca = "$WORK/ca.crt"
ca_key = "$WORK/ca.key"
state = "$WORK/server"
admin = "$WORK/server.sock"
networks = ["fd00::/64", "10.42.0.0/24"]
certificate_lifetime = "${CERT_LIFETIME:-1d}"
poll_interval = "${POLL:-1h}"
lighthouses = ["fd00::1"]
# the lighthouse's IPv4 address, which the server doesn't know about
reserved = ["10.42.0.1"]

[hosts]
"fd00::1" = ["10.9.0.1:4242"]
CONF

cat > lh.toml <<CONF
listen = "[::]:4242"
certificate = "$WORK/lh.crt"
key = "$WORK/lh.key"
ca = ["$WORK/ca.crt"]
am_lighthouse = true
lock_memory = false
local_api = "$WORK/lh.sock"

[[inbound]]
proto = "icmp"
CONF

cat > dev.toml <<CONF
listen = "[::]:4242"
enrollment = "$WORK/dev"
lock_memory = false
sandbox = ${DEV_SANDBOX:-true}
local_api = "$WORK/dev.sock"

[[inbound]]
proto = "icmp"
CONF

unshare -n sleep 1000 &
BPID=$!
sleep 0.2
inb() { nsenter -t $BPID -n -- "$@"; }
ip link add va type veth peer name vb
ip link set vb netns $BPID
ip addr add 10.9.0.1/24 dev va; ip link set va up; ip link set lo up
inb ip addr add 10.9.0.2/24 dev vb; inb ip link set vb up; inb ip link set lo up

"$BIN" server run --config server.toml 2>server.log &
SERVER=$!
"$BIN" run --config lh.toml 2>lh.log &
LH=$!
sleep 0.5

INVITE=$("$BIN" server code --config server.toml --name phone --groups staff)
echo "invite: $INVITE"
inb "$BIN" enroll "$INVITE" --state "$WORK/dev" --yes
"$BIN" print "$WORK/dev/bundle" | head -4
"$BIN" server devices --config server.toml

# not through inb: $! has to be the node, not a subshell
nsenter -t $BPID -n -- "$BIN" run --config dev.toml 2>dev.log &
DEV=$!
sleep 1
# the device finds the lighthouse through the bundle's hosts
inb ping -6 -c 3 -i 0.2 fd00::1 | tail -2
ping -6 -c 3 -i 0.2 fd00::2 | tail -2

if [ -n "$EXTRA" ]; then . "$EXTRA"; fi

kill $DEV $LH $SERVER 2>/dev/null || true
kill $BPID 2>/dev/null || true
wait 2>/dev/null || true
echo "--- server.log"; cat server.log
echo "--- lh.log"; cat lh.log
echo "--- dev.log"; cat dev.log
