#!/bin/sh
# Tests the quick start's compose file (docs/compose/compose.yaml) with
# podman compose: the server and Caddy as the file has them, with a locally
# built image, Caddy's own CA instead of Let's Encrypt, and port 8443
# instead of 80/443 (rootless). The network is set up through Caddy as in
# a browser (curl), two devices (busybox with the client image's binary)
# enroll with invites from the web interface, and ping each other: they
# find each other through the lighthouse in the server's container (which
# runs only with its sandbox).
#
#   podman build --target server -t localhost/weft-server:compose-test .
#   podman build --target client -t localhost/weft:compose-test .
#   scripts/compose-test.sh
#
# Leaves nothing behind (compose down -v), unless KEEP=1.
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
IMAGE=${IMAGE:-localhost/weft-server:compose-test}
CLIENT_IMAGE=${CLIENT_IMAGE:-localhost/weft:compose-test}
WORK=$(mktemp -d /tmp/weft-compose.XXXXXX)
PROJECT=weft-compose-test
cd "$WORK"

fail() {
  echo "FAILED: $*"
  podman compose -p $PROJECT logs weft 2>/dev/null | tail -40
  exit 1
}
compose() { podman compose -p $PROJECT "$@" 2>/dev/null; }
cleanup() {
  [ "${KEEP:-}" = 1 ] && { echo "kept: $WORK, project $PROJECT"; return; }
  compose down -v -t 3 >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

# the file as users get it, with the test's domain, image and ports; the
# devices reach the lighthouse inside the compose network
sed -e "s|weft.example.com:4242|weft:4242|" \
  -e "s|https://weft.example.com|https://weft.test:8443|" \
  -e "s|\"weft.example.com\"|\"weft.test:8443\", \"--internal-certs\"|" \
  -e "s|ghcr.io/justusjz/weft-server:.*|$IMAGE|" \
  -e '/"80:80"/d; s|"443:443"|"8443:8443"|; /"443:443\/udp"/d' \
  "$ROOT/docs/compose/compose.yaml" > compose.yaml
grep -q 8443 compose.yaml && ! grep -v "^ *#" compose.yaml | grep -q example.com || fail "the compose file changed shape"

podman build -q -t localhost/weft:compose-device -f - . >/dev/null <<EOF
FROM $CLIENT_IMAGE AS weft
FROM docker.io/library/busybox
COPY --from=weft /weft /weft
EOF
# rootless, CAP_IPC_LOCK doesn't lift the memlock limit (only in the
# host's user namespace), so the lighthouse can't lock its memory here
cat > compose.override.yaml <<EOF
services:
  weft:
    environment:
      WEFT_SERVER_LIGHTHOUSE_LOCK_MEMORY: "false"
  caddy:
    networks:
      default:
        aliases: [weft.test]
$(for d in a b; do cat <<DEV
  $d:
    image: localhost/weft:compose-device
    command: ["sleep", "100000"]
    cap_add: [NET_ADMIN, IPC_LOCK, NET_RAW]
    devices: [/dev/net/tun]
    environment:
      SSL_CERT_FILE: /caddy/caddy/pki/authorities/local/root.crt
    volumes:
      - caddy-data:/caddy:ro
DEV
done)
EOF

(umask 077; head -c 32 /dev/urandom | base64 > server.secret)
compose up -d >/dev/null || fail "compose up"

# the link the server logs before the setup (after deriving its data key
# first, with Argon2), as in the quick start
for i in $(seq 1 100); do
  # without the colours of compose's logs
  LINK=$(compose logs weft 2>&1 | sed 's/\x1b\[[0-9;]*m//g' |
    sed -n 's/.*isn.t set up yet.* link=\([^ ]*\).*/\1/p' | tail -1)
  [ -n "$LINK" ] && break
  sleep 0.3
done
case ${LINK:-} in https://weft.test:8443/admin/login#?*) ;; *) fail "no sign-in link: ${LINK:-}" ;; esac
# and one made on demand
compose exec -T weft /weft-server login --name compose-admin | grep -q "^https://weft.test:8443/admin/login#" ||
  fail "weft-server login"

# Caddy's CA, once it made its certificate
for i in $(seq 1 100); do
  compose exec -T caddy cat /data/caddy/pki/authorities/local/root.crt > caddy-ca.pem && break
  sleep 0.3
done
[ -s caddy-ca.pem ] || fail "Caddy has no CA"

ORIGIN=https://weft.test:8443
c() { curl -s --cacert caddy-ca.pem --resolve weft.test:8443:127.0.0.1 "$@"; }
for i in $(seq 1 50); do
  c -o /dev/null "$ORIGIN/admin/" && break
  sleep 0.2
done
c "$ORIGIN/admin/" | grep -q '<div id="root">' || fail "no web interface through Caddy"
c -D login.head -o /dev/null -H "Origin: $ORIGIN" -H "Content-Type: application/json" \
  --data "{\"token\": \"${LINK#*#}\"}" "$ORIGIN/admin/api/login"
# behind Caddy (--forwarded), the cookie is a secure one
COOKIE=$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\);.*/\1/p' login.head | tr -d '\r')
case $COOKIE in __Host-weft-admin=?*) ;; *) fail "no session cookie: $(cat login.head)" ;; esac
CSRF=$(c -H "Cookie: $COOKIE" "$ORIGIN/admin/api/session" | sed 's/.*"csrf":"\([^"]*\)".*/\1/')
post() {
  c -H "Cookie: $COOKIE" -H "Origin: $ORIGIN" -H "X-CSRF-Token: $CSRF" \
    -H "Content-Type: application/json" --data "$2" "$ORIGIN/admin/api/$1"
}
[ "$(post setup "{\"name\": \"compose test\", \"networks\": [\"fd00::/64\"]}")" = "{}" ] ||
  fail "the setup"
for i in $(seq 1 100); do
  compose logs weft 2>&1 | grep -q "serving its network" && break
  sleep 0.2
done
compose logs weft 2>&1 | grep -q "serving its network" || fail "the server doesn't serve the network"
# the client's address, from Caddy's X-Forwarded-For, not Caddy's own
compose exec -T weft /weft-server audit | grep -q "setup signed in" || fail "no audit entry"

for d in a b; do
  INVITE=$(post codes "{\"name\": \"dev-$d\", \"valid_for\": 3600}" | sed 's/.*"invite":"\([^"]*\)".*/\1/')
  case $INVITE in weft://*) ;; *) fail "no invite: $INVITE" ;; esac
  echo "$INVITE" | compose exec -T $d /weft enroll --state /var/lib/weft --yes >/dev/null ||
    fail "dev-$d didn't enroll"
  compose exec -T $d sh -c 'cat > /dev.toml' <<CONF
listen = "[::]:4242"
enrollment = "/var/lib/weft"
lock_memory = false

[[inbound]]
proto = "icmp"
CONF
  podman exec -d ${PROJECT}_${d}_1 /weft run --config /dev.toml
done
compose exec -T weft /weft-server devices

for i in $(seq 1 30); do
  compose exec -T a ping -6 -c 1 -W 1 fd00::3 >/dev/null 2>&1 && break
  sleep 1
done
compose exec -T a ping -6 -c 3 -W 2 fd00::3 >/dev/null || fail "dev-a can't ping dev-b"
compose exec -T b ping -6 -c 3 -W 2 fd00::2 >/dev/null || fail "dev-b can't ping dev-a"
echo "--- passed (compose)"
