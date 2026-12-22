#!/bin/sh
# Test the JNI bridge on the host's JVM, with Java stand-ins for the
# Kotlin classes (same JNI names and signatures):
#
#   android/native/jvm-test/run.sh
#
# Needs a JDK, and Weft built (cargo build --release, for the profile, and
# cargo build --release --features server --bin weft-server, for the
# reference server it enrolls at, over plain HTTP on loopback).
set -eu
cd "$(dirname "$0")"
ROOT=$(realpath ../../..)
(cd .. && cargo build --release -q)
WORK=$(mktemp -d)
SERVER=
trap '[ -z "$SERVER" ] || kill "$SERVER"; rm -rf "$WORK"' EXIT
W=$ROOT/target/release/weft
S=$ROOT/target/release/weft-server
(
  cd "$WORK"
  "$W" ca --unencrypted --name "test CA" >/dev/null 2>&1
  "$W" keygen --out phone >/dev/null 2>&1
  "$W" sign --ca-key ca.key --valid-for 1d --public-key phone.pub --name phone \
    --addresses fd00::2/64 >/dev/null 2>&1
  {
    echo 'listen = "[::]:0"'
    echo 'mtu = 1280'
    printf 'certificate = """\n%s"""\n' "$(cat phone.crt)"
    printf 'key = """\n%s"""\n' "$(cat phone.key)"
    printf 'ca = ["""\n%s"""]\n' "$(cat ca.crt)"
    printf '[[routes]]\nprefix = "192.168.1.0/24"\nvia = "fd00::1"\n'
  } > profile.toml
)
PORT=${PORT:-47321}
cat > "$WORK/server.toml" <<CONF
url = "http://127.0.0.1:$PORT"
ca = "$WORK/ca.crt"
ca_key = "$WORK/ca.key"
networks = ["fd00::/64", "10.42.0.0/24"]
lighthouses = ["fd00::1"]
# renewed within about two minutes, for the enrollment thread's events
certificate_lifetime = "2m"
poll_interval = "1m"

[hosts]
"fd00::1" = ["192.0.2.1:4242"]
CONF
head -c 32 /dev/urandom | base64 > "$WORK/server.secret"
STORE="--state $WORK/server --secret-file $WORK/server.secret"
"$S" import --config "$WORK/server.toml" $STORE >/dev/null
"$S" run $STORE --listen "127.0.0.1:$PORT" --admin "$WORK/server.sock" 2>"$WORK/server.log" &
SERVER=$!
for _ in $(seq 50); do
  [ -S "$WORK/server.sock" ] && break
  sleep 0.1
done
INVITE=$("$S" code --admin "$WORK/server.sock" --name phone --groups staff)
SECOND=$("$S" code --admin "$WORK/server.sock" --name tablet)
MACHINE=$("$S" code --admin "$WORK/server.sock" --name kiosk --machine)
javac -d "$WORK/classes" dev/nefario/weft/*.java
java --enable-native-access=ALL-UNNAMED -Djava.library.path=../target/release -cp "$WORK/classes" \
  dev.nefario.weft.Test "$WORK/profile.toml" "$INVITE" "$SECOND" "$MACHINE"
