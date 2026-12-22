#!/bin/sh
# End-to-end test of the enrollment protocol: a CA, the reference server
# (HTTPS with a test TLS CA), a lighthouse configured by hand, and a device
# that enrolls with an enrollment code and runs from its state directory.
# The lighthouse and the server are in namespace A, the device in B,
# connected by a veth pair. Needs no root, only user namespaces, and
# openssl for the test TLS certificates:
#
#   cargo build --release
#   cargo build --release --features server --bin weft-server
#   unshare -Urn scripts/e2e/enroll.sh target/release/weft
#
# The server is the weft-server next to weft, or $SERVER_BIN.
#
# SCENARIO picks what happens once the device runs:
#   basic   pings both ways (the default)
#   renew   certificates live 2 minutes: the device renews twice, with new
#           keys, and stays reachable
#   remove  the device gets new groups in the web interface, and renews with
#           them; then it's removed on the server: it learns that at its
#           next poll and stops with an error, its keys deleted
#   oidc    the device enrolls by signing in, at a fake OIDC provider
#           (oidc.py; curl plays the browser); then the provider ends the
#           session, the device is asked to sign in again, and does, with
#           weft reauth
#   expired the device starts only after its certificate (2 minutes) has
#           expired, with the server down: it waits, and once the server is
#           back, renews and starts
#   proxy   the device's node reaches the server only through its `proxy`
#           (connect_proxy.py), and ignores HTTPS_PROXY
#   builtin the server runs its own lighthouse (--lighthouse) instead of
#           the one configured by hand; a second device (in namespace A)
#           finds the first through it. Certificates live 2 minutes: the
#           server renews the lighthouse's, and the devices still connect
#   segments as builtin, but both devices are put into a segment in the web
#           interface: they renew, and get each other's multicast once both
#           accepted it (weft accept)
#   setup   as builtin, but the server starts with an empty database, and
#           the network is set up in its web interface (curl plays the
#           browser) instead of imported. With SETUP_OIDC=1, signing in
#           too (with oidc.py), and the first device enrolls by signing in,
#           with the invite the web interface shows
#
# With SERVER_NAME set, the server is reached by that name: weft enroll
# from a hosts file mounted over /etc/hosts, the node through dnsd.py
# (needs a mount namespace: unshare -Urnm). DEV_SANDBOX=false runs the
# device without the sandbox.
#
# With NETWORKS=1 (and a mount namespace, unshare -Urnm), the device
# enrolls as a network of its own: weft enroll without --state writes
# /var/lib/weft/<name> with its config.toml (tmpfs over /var/lib, /run and
# /etc/weft here), it runs with weft run --network, and weft status and
# weft reauth find it without arguments.
set -e
BIN=$(realpath "$1")
SERVER_BIN=$(realpath "${SERVER_BIN:-$(dirname "$BIN")/weft-server}")
DIR=$(dirname "$(realpath "$0")")
SCENARIO=${SCENARIO:-basic}
WORK=$(mktemp -d)
cd "$WORK"
# never the host's systemd-resolved
export PATH="$DIR/fake:$PATH" RESOLVECTL_LOG="$WORK/resolvectl.log"
# whether zones can be used here: as Weft sees it, from the host's files
RESOLVED=
[ "$(grep '^nameserver' /etc/resolv.conf)" = "nameserver 127.0.0.53" ] &&
  [ -e /run/systemd/resolve/resolv.conf ] && RESOLVED=1
FAILED=
fail() { echo "FAIL: $*"; FAILED=1; }

case $SCENARIO in
  basic) CERT_LIFETIME=1d POLL=1h ;;
  renew) CERT_LIFETIME=2m POLL=1m ;;
  remove) CERT_LIFETIME=1d POLL=1m ;;
  expired) CERT_LIFETIME=2m POLL=1m ;;
  oidc) CERT_LIFETIME=1d POLL=1m ;;
  proxy) CERT_LIFETIME=1d POLL=1m ;;
  builtin) CERT_LIFETIME=2m POLL=1m ;;
  segments) CERT_LIFETIME=1d POLL=1m ;;
  setup) CERT_LIFETIME=30d POLL=1h ;;
  *) echo "unknown scenario $SCENARIO"; exit 2 ;;
esac

DEVSTATE=$WORK/dev
DEVCONF="--config dev.toml"
DEVAPI="--local-api $WORK/dev.sock"
if [ -n "$NETWORKS" ]; then
  mount -t tmpfs tmpfs /var/lib
  mkdir /var/lib/weft
  mount -t tmpfs tmpfs /run
  mkdir /run/weft
  # networks configured by hand, as the host's own
  [ -d /etc/weft ] && mount -t tmpfs tmpfs /etc/weft
  # the CA "e2e CA" suggests the name
  DEVSTATE=/var/lib/weft/e2e-ca
  DEVCONF="--network e2e-ca"
  DEVAPI=
fi

# the server's own lighthouse
BUILTIN=
case $SCENARIO in builtin | segments | setup) BUILTIN=1 ;; esac

HOST=10.9.0.1
SAN=IP:10.9.0.1
DNS=
if [ -n "$SERVER_NAME" ]; then
  printf "127.0.0.1 localhost\n10.9.0.1 %s\n" "$SERVER_NAME" > hosts
  mount --bind hosts /etc/hosts
  # weft enroll uses the C library: only the file (systemd-resolved, if
  # nsswitch.conf asks it, wouldn't see it)
  echo "hosts: files" > nsswitch.conf
  mount --bind nsswitch.conf /etc/nsswitch.conf
  HOST=$SERVER_NAME
  SAN="DNS:$SERVER_NAME,IP:10.9.0.1"
  DNS='dns_servers = ["10.9.0.1:5353"]'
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
certificate_lifetime = "$CERT_LIFETIME"
poll_interval = "$POLL"
CONF
if [ "$SCENARIO" = builtin ]; then
  # a network behind the server's own lighthouse, for staff
  cat >> server.toml <<CONF

[[routes]]
prefix = "10.77.0.0/16"
groups = ["staff"]
CONF
fi
if [ -z "$BUILTIN" ]; then
  cat >> server.toml <<CONF
lighthouses = ["fd00::1"]
# the lighthouse's IPv4 address, which the server doesn't know about
reserved = ["10.42.0.1"]

[hosts]
"fd00::1" = ["10.9.0.1:4242"]
CONF
fi
SIGNS_IN=
[ "$SCENARIO" = oidc ] || [ -n "$SETUP_OIDC" ] && SIGNS_IN=1
if [ -n "$SIGNS_IN" ]; then
  echo '{"sub": "u-1", "email": "alice@example.com", "email_verified": true, "groups": ["staff", "everyone"]}' > user.json
fi
if [ "$SCENARIO" = oidc ]; then
  echo "secret-1" > client.secret
  cat >> server.toml <<CONF

[oidc]
issuer = "http://127.0.0.1:9000"
client_id = "weft"
client_secret_file = "$WORK/client.secret"
allowed_domains = ["example.com"]
groups = ["staff"]
check_interval = "1m"
CONF
fi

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
$DNS
$([ "$SCENARIO" = proxy ] && echo 'proxy = "http://10.9.0.1:3128"')

[[inbound]]
proto = "icmp"
CONF
if [ "$SCENARIO" = segments ]; then
  # reports often, for the segment's members. No firewall rule for the
  # multicast: accepting it is enough
  sed -i '1i report_interval = 2' dev.toml
fi

unshare -n sleep 1000 &
BPID=$!
DEV= DEV2= CPID= LH= SERVER= DNSD=
# also when a step fails (set -e)
trap 'kill $DEV $DEV2 $LH $SERVER $DNSD $IDP $PROXY $BPID $CPID $LPID 2>/dev/null || true' EXIT
sleep 0.2
inb() { nsenter -t $BPID -n -- "$@"; }
ip link add va type veth peer name vb
ip link set vb netns $BPID
ip addr add 10.9.0.1/24 dev va; ip link set va up; ip link set lo up
inb ip addr add 10.9.0.2/24 dev vb; inb ip link set vb up; inb ip link set lo up
inc() { nsenter -t $CPID -n -- "$@"; }
if [ -n "$BUILTIN" ]; then
  # namespace C for the second device (A has the lighthouse's TUN, whose
  # route covers the overlay), routed to B through A
  unshare -n sleep 1000 &
  CPID=$!
  sleep 0.2
  ip link add vc type veth peer name vd
  ip link set vd netns $CPID
  ip addr add 10.9.1.1/24 dev vc; ip link set vc up
  inc ip addr add 10.9.1.2/24 dev vd; inc ip link set vd up; inc ip link set lo up
  inc ip route add default via 10.9.1.1
  inb ip route add 10.9.1.0/24 via 10.9.0.1
  sysctl -qw net.ipv4.ip_forward=1
fi

IDP=
if [ -n "$SIGNS_IN" ]; then
  python3 -I "$DIR/oidc.py" 9000 weft secret-1 "$WORK/user.json" "$WORK/revoked" &
  IDP=$!
  sleep 0.5
fi
PROXY=
LPID=
if [ "$SCENARIO" = proxy ]; then
  python3 -I "$DIR/connect_proxy.py" 10.9.0.1 3128 "$WORK/proxy.log" &
  PROXY=$!
fi
# the configuration into the database, once; the CA key encrypted with
# the secret
head -c 32 /dev/urandom | base64 > secret
if [ "$SCENARIO" != setup ]; then
  "$SERVER_BIN" import --config server.toml --state "$WORK/server" --secret-file "$WORK/secret"
fi
export WEFT_SERVER_ADMIN="$WORK/server.sock"
LIGHTHOUSE=
if [ -n "$BUILTIN" ]; then
  LIGHTHOUSE="--lighthouse --lighthouse-endpoint 10.9.0.1:4242 --lighthouse-lock-memory false
    --lighthouse-local-api $WORK/lh.sock"
fi
server() {
  # a subshell (&) of its own: exec, so that $! is the server
  # shellcheck disable=SC2086
  exec "$SERVER_BIN" run --state "$WORK/server" --secret-file "$WORK/secret" \
    --listen 10.9.0.1:8443 --tls-certificate "$WORK/tls.pem" --tls-key "$WORK/tls.key" \
    $LIGHTHOUSE
}
server 2>server.log &
SERVER=$!
if [ -n "$BUILTIN" ]; then
  # the server's: its log goes to server.log
  : > lh.log
else
  "$BIN" run --config lh.toml 2>lh.log &
  LH=$!
fi
if [ -n "$SERVER_NAME" ]; then
  python3 -I "$DIR/dnsd.py" 10.9.0.1 5353 "$WORK/hosts" &
  DNSD=$!
fi
sleep 0.5
# the server derives its data key first (Argon2, a second or more)
for i in $(seq 1 300); do [ -S server.sock ] && break; sleep 0.1; done
[ -S server.sock ] || fail "the server didn't start: $(cat server.log)"

if [ "$SCENARIO" = setup ]; then
  # the empty database's network, set up in the web interface: a link
  # without the server's address (which it doesn't know yet), a session,
  # and the setup, with the session's CSRF token
  ORIGIN="https://$HOST:8443"
  LINK=$("$SERVER_BIN" login --name e2e-setup 2>/dev/null)
  case $LINK in /admin/login#?*) ;; *) fail "not a link before the setup: $LINK" ;; esac
  curl -s --cacert tls-ca.pem -D setup.head -o /dev/null -H "Origin: $ORIGIN" \
    -H "Content-Type: application/json" --data "{\"token\": \"${LINK#*#}\"}" \
    "$ORIGIN/admin/api/login"
  COOKIE=$(sed -n 's/^Set-Cookie: \([^;]*\);.*/\1/p' setup.head | tr -d '\r')
  curl -s --cacert tls-ca.pem -H "Cookie: $COOKIE" "$ORIGIN/admin/api/session" > session.json
  grep -q '"configured":false' session.json || fail "set up already: $(cat session.json)"
  CSRF=$(sed 's/.*"csrf":"\([^"]*\)".*/\1/' session.json)
  # enrolling devices isn't possible yet
  curl -s --cacert tls-ca.pem -o /dev/null -w '%{http_code}' "$ORIGIN/sign-in/00" | grep -q 503 ||
    fail "a page other than the web interface's before the setup"
  # without the CSRF token: refused
  curl -s --cacert tls-ca.pem -o /dev/null -w '%{http_code}' -H "Cookie: $COOKIE" \
    -H "Origin: $ORIGIN" -H "Content-Type: application/json" --data '{}' \
    "$ORIGIN/admin/api/setup" | grep -q 403 || fail "a setup without the CSRF token"
  curl -s --cacert tls-ca.pem -H "Cookie: $COOKIE" -H "Origin: $ORIGIN" \
    -H "X-CSRF-Token: $CSRF" -H "Content-Type: application/json" \
    --data "{\"name\": \"e2e network\", \"url\": \"$ORIGIN\", \"networks\": [\"fd00::/64\", \"10.42.0.0/24\"]}" \
    "$ORIGIN/admin/api/setup" > setup.json
  [ "$(cat setup.json)" = "{}" ] || fail "the setup failed: $(cat setup.json)"
  for i in $(seq 1 100); do grep -q "serving its network" server.log && break; sleep 0.1; done
  grep -q "serving its network" server.log || fail "the server didn't start serving: $(cat server.log)"
  "$SERVER_BIN" audit | grep -q 'e2e-setup set the network up: CA "e2e network"' ||
    fail "the setup isn't in the audit log"
  # the session goes on
  curl -s --cacert tls-ca.pem -H "Cookie: $COOKIE" "$ORIGIN/admin/api/session" |
    grep -q '"configured":true' || fail "not configured after the setup"
  if [ -n "$SETUP_OIDC" ]; then
    # signing in, set up in the web interface: the provider is asked in
    # the background, then the page has the invite for everyone
    curl -s --cacert tls-ca.pem -H "Cookie: $COOKIE" -H "Origin: $ORIGIN" \
      -H "X-CSRF-Token: $CSRF" -H "Content-Type: application/json" \
      --data '{"issuer": "http://127.0.0.1:9000", "client_id": "weft", "client_secret": "secret-1", "allowed_domains": ["example.com"], "groups": ["staff"], "check_interval": "1m"}' \
      "$ORIGIN/admin/api/sign-in" > oidc.json
    [ "$(cat oidc.json)" = "{}" ] || fail "setting signing in up failed: $(cat oidc.json)"
    for i in $(seq 1 50); do
      curl -s --cacert tls-ca.pem -H "Cookie: $COOKIE" "$ORIGIN/admin/api/sign-in" > sign-in.json
      grep -q '"state":"ready"' sign-in.json && break
      sleep 0.2
    done
    grep -q '"state":"ready"' sign-in.json || fail "the provider isn't ready: $(cat sign-in.json)"
    grep -q '"client_secret"' sign-in.json && fail "the page shows the client secret"
    WEB_INVITE=$(python3 -I -c 'import json, sys; print(json.load(sys.stdin)["invite"])' <sign-in.json)
    "$SERVER_BIN" audit | grep -q "e2e-setup set signing in up with http://127.0.0.1:9000" ||
      fail "signing in isn't in the audit log"
  fi
fi

# a browser: sign in at the URL in file $1, and enter the code the page
# shows on file descriptor $2
browse() {
  for i in $(seq 1 50); do grep -q "/sign-in/" "$1" && break; sleep 0.1; done
  URL=$(grep -o "https://[^ ]*/sign-in/[0-9a-f]*" "$1" | head -1)
  curl -s -L --cacert tls-ca.pem "$URL" > page.html
  CODE=$(grep -o 'class="code">[A-Z]*' page.html | sed 's/.*>//')
  [ -n "$CODE" ] || fail "no code on the page: $(cat page.html)"
  echo "$CODE" >&"$2"
}

INVITE=$("$SERVER_BIN" code --name phone --groups staff)
echo "invite: $INVITE"
if [ -n "$SIGNS_IN" ]; then
  # signing in instead of the code
  INVITE=${WEB_INVITE:-$("$SERVER_BIN" invite)}
  echo "invite: $INVITE"
  mkfifo code.fifo
  exec 3<>code.fifo
  nsenter -t $BPID -n -- "$BIN" enroll "$INVITE" --state "$WORK/dev" --name phone --yes \
    <code.fifo >enroll.out 2>&1 &
  ENROLL=$!
  browse enroll.out 3
  wait $ENROLL || fail "enrolling by signing in: $(cat enroll.out)"
  grep -q "groups: staff\." enroll.out || fail "not the provider's groups: $(cat enroll.out)"
else
  # the invite on standard input, not in argv (where local users see it)
  if [ -n "$NETWORKS" ]; then
    echo "$INVITE" | inb "$BIN" enroll --yes >enroll.out
    cat enroll.out
    grep -q "weft@e2e-ca" enroll.out || fail "weft enroll didn't name the network"
    # the generated configuration, for running here
    printf 'lock_memory = false\nsandbox = %s\n%s\n' "${DEV_SANDBOX:-true}" "$DNS" \
      >>"$DEVSTATE/config.toml"
    [ "$(stat -c %a "$DEVSTATE")" = 700 ] || fail "the network's directory isn't private"
    # the name is taken now
    "$SERVER_BIN" code --name again | inb "$BIN" enroll --network e2e-ca --yes 2>again.out &&
      fail "enrolled into a taken name"
    grep -q "already" again.out || fail "taken name: $(cat again.out)"
  else
    echo "$INVITE" | inb "$BIN" enroll --state "$WORK/dev" --yes
  fi
fi
"$BIN" print "$DEVSTATE/bundle" | head -4
if [ -n "$BUILTIN" ]; then
  # a second device, in namespace C
  sed -e "s|$WORK/dev\"|$WORK/dev2\"|; s|dev.sock|dev2.sock|" dev.toml > dev2.toml
  "$SERVER_BIN" code --name laptop | inc "$BIN" enroll --state "$WORK/dev2" --yes
  # names are hostnames, each only once
  "$SERVER_BIN" code --name Laptop 2>name.out && fail "a code for a name that's taken"
  grep -q "the name Laptop is taken" name.out || fail "a taken name: $(cat name.out)"
  "$SERVER_BIN" code --name "my laptop" 2>name.out && fail "a code for a name that's no hostname"
fi
"$SERVER_BIN" devices

# the web interface: a one-time link signs in (the token in its fragment,
# which the page's form sends), the cookie keeps the session
LINK=$("$SERVER_BIN" login --name e2e-admin)
ORIGIN=${LINK%%/admin/*}
TOKEN=${LINK#*#}
curl -s --cacert tls-ca.pem "${LINK%%#*}" | grep -q '<div id="root">' || fail "no sign-in page"
curl -s --cacert tls-ca.pem -D web.head -o /dev/null -H "Origin: $ORIGIN" \
  -H "Content-Type: application/json" --data "{\"token\": \"$TOKEN\"}" "$ORIGIN/admin/api/login"
COOKIE=$(sed -n 's/^Set-Cookie: \([^;]*\);.*/\1/p' web.head | tr -d '\r')
case $COOKIE in __Host-weft-admin=?*) ;; *) fail "no session cookie: $(cat web.head)" ;; esac
curl -s --cacert tls-ca.pem -H "Cookie: $COOKIE" "$ORIGIN/admin/api/session" | grep -q "\"name\":\"e2e-admin\"" ||
  fail "not signed in with the session"
curl -s --cacert tls-ca.pem -o /dev/null -w '%{http_code}' -H "Origin: $ORIGIN" \
  -H "Content-Type: application/json" --data "{\"token\": \"$TOKEN\"}" "$ORIGIN/admin/api/login" |
  grep -q 403 || fail "a link worked twice"
"$SERVER_BIN" audit | grep -q "e2e-admin signed in to the web interface" || fail "no audit entry"

if [ -n "$SERVER_NAME" ]; then
  # from here on, the name only resolves through DNS
  umount /etc/hosts /etc/nsswitch.conf
fi

audit() { "$SERVER_BIN" audit; }
serial() { "$BIN" print "$DEVSTATE/bundle" | awk '/serial:/ {print $2}'; }
pings() {
  if [ -n "$BUILTIN" ]; then
    # the built-in lighthouse answers no pings (no [[inbound]]): the
    # devices find each other through it
    inb ping -6 -c 3 -i 0.2 -w 5 fd00::3 >/dev/null || fail "$1: no ping to the second device"
    inc ping -6 -c 3 -i 0.2 -w 5 fd00::2 >/dev/null || fail "$1: no ping to the first device"
    return
  fi
  # the device finds the lighthouse through the bundle's hosts
  inb ping -6 -c 3 -i 0.2 -w 5 fd00::1 >/dev/null || fail "$1: no ping to the lighthouse"
  ping -6 -c 3 -i 0.2 -w 5 fd00::2 >/dev/null || fail "$1: no ping to the device"
}

if [ "$SCENARIO" = expired ]; then
  echo "waiting for the certificate to expire"
  sleep 125
  # the server is down at first: the device has to wait
  kill $SERVER; wait $SERVER 2>/dev/null || true
  # and stops cleanly while waiting
  nsenter -t $BPID -n -- "$BIN" run $DEVCONF 2>dev-first.log &
  DEV=$!
  sleep 1
  kill $DEV
  RC=0; wait $DEV || RC=$?
  [ $RC -eq 0 ] || fail "stopping while waiting exited with $RC"
  grep -q "waiting for a new certificate" dev-first.log || fail "the first start didn't wait"
  grep -q "stopping" dev-first.log || fail "the first start didn't stop"
fi

if [ "$SCENARIO" = builtin ] && [ -n "$RESOLVED" ]; then
  # --yes accepted the zone; here, it waits until the device runs
  grep -q '^accepted_zones = \["internal"\]' "$DEVSTATE/accepted.toml" ||
    fail "weft enroll --yes didn't accept the zone: $(cat "$DEVSTATE/accepted.toml")"
  sed -i '/^accepted_zones/d' "$DEVSTATE/accepted.toml"
fi

# not through inb: $! has to be the node, not a subshell; a proxy in the
# environment (port 9: nothing there) must make no difference
nsenter -t $BPID -n -- env HTTPS_PROXY=http://10.9.0.1:9 "$BIN" run $DEVCONF 2>dev.log &
DEV=$!
DEV2=
if [ -n "$BUILTIN" ]; then
  nsenter -t $CPID -n -- env RESOLVECTL_LOG= "$BIN" run --config dev2.toml 2>dev2.log &
  DEV2=$!
fi
sleep 1
if [ "$SCENARIO" = expired ]; then
  inb "$BIN" status $DEVAPI 2>&1 | grep -q "waiting for a new certificate" ||
    fail "weft status doesn't say it's waiting"
  server 2>>server.log &
  SERVER=$!
  # the next try comes a minute later (plus up to 10%), then the node starts
  for i in $(seq 1 90); do grep -q "tunnel established" dev.log && break; sleep 1; done
  grep -q "got a new certificate" dev.log || fail "no new certificate while waiting"
  [ "$(serial)" -ge 2 ] || fail "no renewal (serial $(serial))"
fi
pings "after the start"

case $SCENARIO in
  basic)
    # weft reauth through the node's local API and its enrollment thread
    # to the server, which refuses: a device enrolled with a code has no
    # user to sign in (weft reauth wants a terminal: script)
    inb script -qec "$BIN reauth $DEVAPI" /dev/null </dev/null >reauth.out 2>&1 || true
    grep -q "the server doesn't allow it" reauth.out || fail "weft reauth: $(cat reauth.out)"
    if [ -n "$NETWORKS" ]; then
      # the one node running, found without arguments
      inb "$BIN" status >status.out 2>&1 || fail "weft status: $(cat status.out)"
      if mountpoint -q /etc/weft; then
        # a configuration by hand in /etc/weft too: which one is meant?
        mkdir /etc/weft/e2e-ca
        cp "$DEVSTATE/config.toml" /etc/weft/e2e-ca/
        "$BIN" run --network e2e-ca 2>two.out && fail "ran with two configurations"
        grep -q "two configurations" two.out || fail "two configurations: $(cat two.out)"
      fi
    fi
    ;;
  oidc)
    # the provider ends the session: the server's next check finds out,
    # and the device's next poll is asked to sign in again
    touch revoked
    for i in $(seq 1 200); do grep -q "sign in again" dev.log && break; sleep 1; done
    grep -q "sign in again" dev.log || fail "the device wasn't asked to sign in again"
    rm revoked
    mkfifo reauth.fifo
    exec 4<>reauth.fifo
    # not through inb: $! has to be script, not a subshell
    nsenter -t $BPID -n -- script -qec "$BIN reauth $DEVAPI" /dev/null \
      <reauth.fifo >reauth.out 2>&1 &
    REAUTH=$!
    browse reauth.out 4
    for i in $(seq 1 30); do grep -q "Signed in again" reauth.out && break; sleep 1; done
    grep -q "Signed in again" reauth.out || fail "weft reauth: $(cat reauth.out)"
    kill $REAUTH 2>/dev/null || true
    grep -q "signed in again" dev.log || fail "the node didn't sign in again"
    audit | grep -q "signed in again for alice-linux-1" || fail "not in the audit log"
    pings "after signing in again"
    ;;
  renew)
    KEY=$(cat dev/key)
    # renewals at half the lifetime (plus up to 5%): after about 1 and 2
    # minutes
    for i in $(seq 1 180); do [ "$(serial)" -ge 3 ] && break; sleep 1; done
    [ "$(serial)" -ge 3 ] || fail "no two renewals (serial $(serial))"
    [ "$(cat dev/key)" != "$KEY" ] || fail "the key didn't change"
    [ ! -e dev/new-key ] || fail "a renewal's new key is left"
    [ "$(grep -c "renewed the certificate" dev.log)" -ge 2 ] || fail "no renewals logged"
    sleep 1
    pings "after the renewals"
    ;;
  proxy)
    # the first poll comes within a minute
    for i in $(seq 1 90); do grep -q "10.9.0.1:8443" proxy.log 2>/dev/null && break; sleep 1; done
    grep -q "10.9.0.1:8443" proxy.log 2>/dev/null || fail "no poll through the proxy"
    if grep -q "enrollment server" dev.log; then
      fail "polling failed: $(grep "enrollment server" dev.log)"
    fi
    ;;
  builtin)
    audit | grep -q "new device lighthouse" || fail "no lighthouse device"
    # the route: in the staff device's bundle, through the lighthouse,
    # which serves it through its proxy, for staff only
    "$BIN" print "$DEVSTATE/bundle" | grep -q "routes: *10.77.0.0/16 via fd00::1" ||
      fail "no route in phone's bundle: $("$BIN" print "$DEVSTATE/bundle")"
    # the devices' names: the lighthouse answers for them, and the bundle
    # sends their zone there
    grep -A1 "^\[dns.serve\]" server/lighthouse.toml | grep -q '^zone = "internal"' ||
      fail "the lighthouse serves no names: $(cat server/lighthouse.toml)"
    "$BIN" print "$DEVSTATE/bundle" | grep -q "internal.*fd00::1" ||
      fail "no zone in phone's bundle: $("$BIN" print "$DEVSTATE/bundle")"
    names() {
      for name in "laptop fd00::3" "lighthouse fd00::1"; do
        for i in $(seq 1 40); do
          GOT=$(inb python3 -I "$DIR/dnsq.py" --aaaa fd00::1 "${name% *}.internal" || true)
          [ "$GOT" = "${name#* }" ] && break
          sleep 0.25
        done
        [ "$GOT" = "${name#* }" ] || fail "$1: ${name% *}.internal is \"$GOT\""
      done
    }
    names "after the start"
    "$BIN" print dev2/bundle | grep -q "routes:" && fail "a route for laptop, which isn't staff"
    grep -q "^gateway_proxy = true" server/lighthouse.toml ||
      fail "no gateway_proxy for the lighthouse: $(cat server/lighthouse.toml)"
    grep -A3 "^\[\[inbound\]\]" server/lighthouse.toml | grep -q '"10.77.0.0/16"' ||
      fail "the lighthouse doesn't serve the route: $(cat server/lighthouse.toml)"
    # phone accepted it at enrollment (--yes): a host there (in a namespace
    # of its own, behind namespace A, the lighthouse's: the proxy never
    # reaches the lighthouse's own addresses) answers through the
    # lighthouse's proxy
    unshare -n sleep 1000 &
    LPID=$!
    # until it has its namespace
    for i in $(seq 1 50); do
      [ "$(readlink /proc/$LPID/ns/net)" != "$(readlink /proc/self/ns/net)" ] && break
      sleep 0.1
    done
    ip link add net77 type veth peer name lan77
    ip link set lan77 netns $LPID
    ip addr add 10.77.0.1/16 dev net77; ip link set net77 up
    nsenter -t $LPID -n -- sh -c 'ip addr add 10.77.0.5/16 dev lan77; ip link set lan77 up'
    nsenter -t $LPID -n -- python3 -I "$DIR/echo.py" server 7 &
    ECHO=$!
    sleep 0.5
    "$BIN" status $DEVAPI | grep -q "10.77.0.0/16 via fd00::1: used" ||
      fail "the route isn't used: $("$BIN" status $DEVAPI)"
    inb python3 -I "$DIR/echo.py" tcp 10.77.0.5 7 | grep -q "ok" || fail "no TCP through the route"
    inb python3 -I "$DIR/echo.py" udp 10.77.0.5 7 | grep -q "ok" || fail "no UDP through the route"
    # but not to the lighthouse's own address there
    inb python3 -I "$DIR/echo.py" tcp 10.77.0.1 7 2>/dev/null | grep -q "ok" &&
      fail "TCP through the route to the lighthouse's machine itself"
    # rejected: gone from the device; accepted again: back
    "$BIN" reject 10.77.0.0/16 $DEVAPI
    inb ip route show | grep -q 10.77.0.0/16 && fail "the rejected route is still on the device"
    "$BIN" status $DEVAPI | grep -q "10.77.0.0/16 via fd00::1: rejected" ||
      fail "the route isn't rejected: $("$BIN" status $DEVAPI)"
    "$BIN" accept 10.77.0.0/16 $DEVAPI
    inb ip route show | grep -q 10.77.0.0/16 || fail "the accepted route isn't on the device"
    inb python3 -I "$DIR/echo.py" tcp 10.77.0.5 7 | grep -q "ok" ||
      fail "no TCP through the route accepted again"
    # the zone: decided on by name like the route. Undecided at the start
    # (see above), so the resolver has to be there for it already
    if [ -z "$RESOLVED" ]; then
      "$BIN" status $DEVAPI | grep -q "internal via fd00::1: left out" ||
        fail "the zone isn't listed: $("$BIN" status $DEVAPI)"
      "$BIN" accept internal $DEVAPI | grep -q "accepted internal, but it's left out" ||
        fail "accepting the zone"
    else
      "$BIN" status $DEVAPI | grep -q "internal via fd00::1: not used until accepted" ||
        fail "the zone doesn't wait: $("$BIN" status $DEVAPI)"
      [ ! -e resolvectl.log ] || fail "zones before one was accepted: $(cat resolvectl.log)"
      for i in 1 2; do
        rm -f resolvectl.log
        "$BIN" accept internal $DEVAPI >/dev/null || fail "accepting the zone"
        "$BIN" status $DEVAPI | grep -q "internal via fd00::1: used" ||
          fail "the zone isn't used: $("$BIN" status $DEVAPI)"
        grep -q "^domain .* ~internal$" resolvectl.log && grep -q "^dns .*fd98:fb49:5e44::53" resolvectl.log ||
          fail "the system doesn't know of the zone: $(cat resolvectl.log)"
        for how in "fd98:fb49:5e44::53" "100.100.100.53" "--tcp fd98:fb49:5e44::53"; do
          # shellcheck disable=SC2086
          GOT=$(inb python3 -I "$DIR/dnsq.py" --aaaa $how laptop.internal || true)
          [ "$GOT" = fd00::3 ] || fail "laptop.internal from Weft's resolver ($how) is \"$GOT\""
        done
        [ $i = 2 ] && break
        "$BIN" reject internal $DEVAPI >/dev/null
        grep -q "^revert " resolvectl.log || fail "the rejected zone stays: $(cat resolvectl.log)"
        inb ip route show table all | grep -q 100.100.100.53 && fail "the resolver's route stays"
      done
    fi
    grep -q '^accepted_zones = \["internal"\]' "$DEVSTATE/accepted.toml" ||
      fail "the zone's decision isn't stored: $(cat "$DEVSTATE/accepted.toml")"
    "$BIN" accept corp.example $DEVAPI 2>/dev/null && fail "accepted a zone that isn't offered"
    kill $ECHO $LPID
    # another route, from the web interface: the lighthouse serves it at once
    CSRF=$(curl -s --cacert tls-ca.pem -H "Cookie: $COOKIE" "$ORIGIN/admin/api/session" |
      sed 's/.*"csrf":"\([^"]*\)".*/\1/')
    curl -s --cacert tls-ca.pem -H "Cookie: $COOKIE" -H "Origin: $ORIGIN" -H "X-CSRF-Token: $CSRF" \
      -H "Content-Type: application/json" \
      --data '{"routes": [{"prefix": "10.77.0.0/16", "groups": ["staff"]}, {"prefix": "10.78.0.0/24"}]}' \
      "$ORIGIN/admin/api/routes" > routes.json
    [ "$(cat routes.json)" = "{}" ] || fail "setting the routes: $(cat routes.json)"
    curl -s --cacert tls-ca.pem -H "Cookie: $COOKIE" "$ORIGIN/admin/api/routes" |
      grep -q '"prefix":"10.78.0.0/24"' || fail "the new route isn't listed"
    for i in $(seq 1 10); do grep -q '"10.78.0.0/24"' server/lighthouse.toml && break; sleep 1; done
    grep -q '"10.78.0.0/24"' server/lighthouse.toml ||
      fail "the lighthouse doesn't serve the new route: $(cat server/lighthouse.toml)"
    "$SERVER_BIN" audit | grep -q "set the routes: 10.77.0.0/16 (staff); 10.78.0.0/24" ||
      fail "no audit entry for the routes"
    # the device asks at once when told to, and not again right after
    "$BIN" refresh $DEVAPI > refresh.out || fail "weft refresh: $(cat refresh.out)"
    grep -q "got a new configuration" refresh.out || fail "weft refresh: $(cat refresh.out)"
    "$BIN" print "$DEVSTATE/bundle" | grep -q "10.78.0.0/24" || fail "no new route after weft refresh"
    for i in $(seq 1 10); do
      "$BIN" status $DEVAPI | grep -q "10.78.0.0/24 via fd00::1: not used until accepted" && break
      sleep 1
    done
    "$BIN" status $DEVAPI | grep -q "10.78.0.0/24 via fd00::1: not used until accepted" ||
      fail "the new route doesn't wait: $("$BIN" status $DEVAPI)"
    "$BIN" refresh $DEVAPI | grep -q "less than a minute ago" || fail "refreshed twice in a minute"
    # the status page: the lighthouse runs, knows both devices, and its log
    # comes through (it asks the lighthouse every 15 s)
    for i in $(seq 1 20); do
      curl -s --cacert tls-ca.pem -H "Cookie: $COOKIE" "$ORIGIN/admin/api/status" > status.json
      grep -q '"name":"laptop"' status.json && break
      sleep 1
    done
    grep -q '"running":true' status.json || fail "status: the lighthouse isn't running"
    grep -q '"name":"phone"' status.json || fail "status: the lighthouse doesn't know phone"
    grep -q '"name":"laptop"' status.json || fail "status: the lighthouse doesn't know laptop"
    grep -q 'tunnel established' status.json || fail "status: no log"
    "$SERVER_BIN" remove lighthouse 2>remove.out &&
      fail "the lighthouse could be removed"
    grep -q "own lighthouse" remove.out || fail "removing the lighthouse: $(cat remove.out)"
    KEY=$(cat server/lighthouse.key)
    # the server renews it at half the lifetime, within a minute (its tick)
    for i in $(seq 1 150); do audit | grep -q "renewed lighthouse" && break; sleep 1; done
    audit | grep -q "renewed lighthouse" || fail "the lighthouse wasn't renewed"
    [ "$(cat server/lighthouse.key)" != "$KEY" ] || fail "the lighthouse's key didn't change"
    if grep -q "didn't reload" server.log; then fail "the lighthouse didn't reload"; fi
    # the devices' tunnels to it are gone with the old certificate's
    # handshakes: new ones, through the lighthouse again
    kill $DEV2; wait $DEV2 2>/dev/null || true
    nsenter -t $CPID -n -- env RESOLVECTL_LOG= "$BIN" run --config dev2.toml 2>>dev2.log &
    DEV2=$!
    sleep 2
    pings "after the lighthouse's renewal"
    names "after the lighthouse's renewal"
    # without routes, the lighthouse runs without its proxy: restarted
    routes_json() {
      curl -s --cacert tls-ca.pem -H "Cookie: $COOKIE" -H "Origin: $ORIGIN" -H "X-CSRF-Token: $CSRF" \
        -H "Content-Type: application/json" --data "{\"routes\": $1}" "$ORIGIN/admin/api/routes"
    }
    [ "$(routes_json '[]')" = "{}" ] || fail "removing the routes"
    for i in $(seq 1 10); do grep -q "^gateway_proxy" server/lighthouse.toml || break; sleep 1; done
    grep -q "^gateway_proxy" server/lighthouse.toml && fail "gateway_proxy without routes"
    starts() { grep -c "INFO started name=lighthouse" server.log; }
    for i in $(seq 1 30); do [ "$(starts)" -ge 2 ] && break; sleep 1; done
    [ "$(starts)" -ge 2 ] || fail "the lighthouse didn't restart: $(tail -5 server.log)"
    names "after the lighthouse's restart"
    # a further name, from the web interface: laptop has it once it renewed
    api() {
      curl -s --cacert tls-ca.pem -H "Cookie: $COOKIE" -H "Origin: $ORIGIN" -H "X-CSRF-Token: $CSRF" \
        -H "Content-Type: application/json" --data "$2" "$ORIGIN/admin/api/$1"
    }
    resolves() {
      for i in $(seq 1 90); do
        GOT=$(inb python3 -I "$DIR/dnsq.py" --aaaa fd00::1 "$1" || true)
        [ "$GOT" = "$2" ] && return
        sleep 1
      done
      fail "$1 is \"$GOT\", not \"$2\""
    }
    LAPTOP=$("$SERVER_BIN" devices | awk '/laptop/ {print $1}')
    api devices/hostnames "{\"id\": \"$LAPTOP\", \"hostnames\": [\"phone\"]}" |
      grep -q "phone is a device's own name" || fail "laptop could be called phone"
    [ "$(api devices/hostnames "{\"id\": \"$LAPTOP\", \"hostnames\": [\"Files\"]}")" = "{}" ] ||
      fail "a further name for laptop"
    resolves files.internal fd00::3
    # another zone, then none: the lighthouse reloads, then restarts
    [ "$(api names '{"zone": "home.arpa"}')" = "{}" ] || fail "changing the zone"
    resolves files.home.arpa fd00::3
    resolves files.internal REFUSED
    [ "$(api names '{"zone": null}')" = "{}" ] || fail "turning names off"
    for i in $(seq 1 10); do grep -q "dns.serve" server/lighthouse.toml || break; sleep 1; done
    grep -q "dns.serve" server/lighthouse.toml && fail "the lighthouse still serves names"
    ;;
  segments)
    CSRF=$(curl -s --cacert tls-ca.pem -H "Cookie: $COOKIE" "$ORIGIN/admin/api/session" |
      sed 's/.*"csrf":"\([^"]*\)".*/\1/')
    api() {
      curl -s --cacert tls-ca.pem -H "Cookie: $COOKIE" -H "Origin: $ORIGIN" -H "X-CSRF-Token: $CSRF" \
        -H "Content-Type: application/json" --data "$2" "$ORIGIN/admin/api/$1"
    }
    [ "$(api segments '{"segments": [{"name": "friends", "forward": ["224.0.0.167:53317", "192.0.2.1"]}]}')" != "{}" ] ||
      fail "a segment with a unicast address"
    [ "$(api segments '{"segments": [{"name": "friends", "forward": ["224.0.0.167:53317", "224.0.0.251:5353"]}]}')" = "{}" ] ||
      fail "defining the segment"
    for name in phone laptop; do
      ID=$("$SERVER_BIN" devices | awk "/$name/ {print \$1}")
      [ "$(api devices/segments "{\"id\": \"$ID\", \"segments\": [\"friends\"]}")" = "{}" ] ||
        fail "putting $name into the segment"
    done
    api segments '{"segments": []}' | grep -q "take its devices out first" ||
      fail "the segment could be removed with devices in it"
    # what laptop gets of three packets phone sends to the group
    cat > group.py <<'PY'
import socket, sys
own, listen = sys.argv[1], sys.argv[2] == "listen"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
if listen:
    s.bind(("224.0.0.167", 53317))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                 socket.inet_aton("224.0.0.167") + socket.inet_aton(own))
    s.settimeout(3)
    got = 0
    try:
        while got < 3:
            s.recvfrom(2048)
            got += 1
    except TimeoutError:
        pass
    print(got)
else:
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(own))
    for i in range(3):
        s.sendto(b"announce", ("224.0.0.167", 53317))
PY
    multicast() {
      inc python3 -I group.py 10.42.0.3 listen > group.got &
      LISTEN=$!
      sleep 0.5
      inb python3 -I group.py 10.42.0.2 send
      wait $LISTEN
      cat group.got
    }
    # refreshed, they're asked to renew at once, and get the segment with
    # the certificate that lists it, but don't take part in it by themselves
    LAPAPI="--local-api $WORK/dev2.sock"
    "$BIN" refresh $DEVAPI > /dev/null || fail "weft refresh"
    "$BIN" refresh $LAPAPI > /dev/null || fail "weft refresh for laptop"
    waits="friends, 224.0.0.167:53317: not used until accepted: weft accept friends=224.0.0.167:53317"
    for api in "$DEVAPI" "$LAPAPI"; do
      for i in $(seq 1 90); do "$BIN" status $api | grep -q "$waits" && break; sleep 1; done
      "$BIN" status $api | grep -q "$waits" || fail "the segment doesn't wait: $("$BIN" status $api)"
    done
    grep -q "carry multicast or broadcast this device doesn't take part in" dev.log ||
      fail "the waiting segment isn't logged"
    sleep 3
    GOT=$(multicast)
    [ "$GOT" = 0 ] || fail "$GOT packets before anyone accepted"
    "$BIN" accept friends=224.0.0.167:53317 $DEVAPI
    sleep 3
    GOT=$(multicast)
    [ "$GOT" = 0 ] || fail "$GOT packets before laptop accepted"
    "$BIN" accept friends $LAPAPI
    # laptop's members, and phone's, come with their next reports
    sleep 5
    GOT=$(multicast)
    [ "$GOT" = 3 ] || fail "$GOT of 3 packets with the segment accepted"
    "$BIN" status $DEVAPI | grep -q "friends, 224.0.0.167:53317: used" || fail "not used on phone"
    "$BIN" status $DEVAPI | grep -q "friends, 224.0.0.251:5353: not used until" ||
      fail "phone accepted more than it was told"
    "$BIN" reject friends $LAPAPI
    GOT=$(multicast)
    [ "$GOT" = 0 ] || fail "$GOT packets after laptop rejected"
    if grep -q "isn't in our certificate" dev.log dev2.log; then
      fail "a segment came before the certificate that lists it"
    fi
    ;;
  remove)
    ID=$("$SERVER_BIN" devices | awk '{print $1}')
    # first new groups, from the web interface: the device renews at its
    # next poll (within a minute), with them in its certificate
    CSRF=$(curl -s --cacert tls-ca.pem -H "Cookie: $COOKIE" "$ORIGIN/admin/api/session" |
      sed 's/.*"csrf":"\([^"]*\)".*/\1/')
    KEY=$(cat dev/key)
    curl -s --cacert tls-ca.pem -H "Cookie: $COOKIE" -H "Origin: $ORIGIN" -H "X-CSRF-Token: $CSRF" \
      -H "Content-Type: application/json" --data "{\"id\": \"$ID\", \"groups\": [\"admins\"]}" \
      "$ORIGIN/admin/api/devices/groups" > groups.json
    [ "$(cat groups.json)" = "{}" ] || fail "changing the groups: $(cat groups.json)"
    groups() { "$BIN" print "$DEVSTATE/bundle" | awk '/groups:/ {print $2}'; }
    for i in $(seq 1 90); do [ "$(groups)" = admins ] && break; sleep 1; done
    [ "$(groups)" = admins ] || fail "the device didn't get its new groups ($(groups))"
    [ "$(cat dev/key)" != "$KEY" ] || fail "the key didn't change with the groups"
    audit | grep -q "e2e-admin changed phone's groups: admins instead of staff" ||
      fail "the group change isn't in the audit log"
    sleep 1
    pings "after the new groups"
    "$SERVER_BIN" remove "$ID"
    # the next poll comes within a minute (plus up to 10%)
    for i in $(seq 1 90); do kill -0 $DEV 2>/dev/null || break; sleep 1; done
    if kill -0 $DEV 2>/dev/null; then
      fail "the removed device still runs"
    else
      RC=0; wait $DEV || RC=$?
      [ $RC -ne 0 ] || fail "the removed device exited with 0"
    fi
    [ ! -e dev/key ] || fail "the removed device's key is left"
    "$BIN" print dev/bundle | grep -q removed || fail "the bundle doesn't say removed"
    grep -q "removed this device" dev.log || fail "the removal isn't logged"
    ;;
esac

kill $DEV $DEV2 $LH $SERVER $DNSD $IDP $PROXY 2>/dev/null || true
kill $BPID $CPID 2>/dev/null || true
wait 2>/dev/null || true
echo "--- server.log"; cat server.log
echo "--- lh.log"; cat lh.log
echo "--- dev.log"; cat dev.log
[ -z "$DEV2" ] || { echo "--- dev2.log"; cat dev2.log; }
if [ -n "$FAILED" ]; then
  echo "--- FAILED ($SCENARIO)"
  exit 1
fi
echo "--- passed ($SCENARIO)"
