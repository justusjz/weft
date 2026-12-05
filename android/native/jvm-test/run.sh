#!/bin/sh
# Test the JNI bridge on the host's JVM, with Java stand-ins for the
# Kotlin classes (same JNI names and signatures):
#
#   android/native/jvm-test/run.sh
#
# Needs a JDK, and Weft built (cargo build --release, for the profile).
set -eu
cd "$(dirname "$0")"
ROOT=$(realpath ../../..)
(cd .. && cargo build --release -q)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
W=$ROOT/target/release/weft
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
javac -d "$WORK/classes" dev/nefario/weft/*.java
java --enable-native-access=ALL-UNNAMED -Djava.library.path=../target/release -cp "$WORK/classes" dev.nefario.weft.Test "$WORK/profile.toml"
