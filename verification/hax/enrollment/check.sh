#!/bin/sh
# Runs ProVerif on the extracted enrollment model (target/hax/enrollment, or
# the directory given as the first argument) with enroll.pvl and roles.pvl
# (expanded by m4, with STEPS requests of the device), and compares the
# verdicts with the expected ones (see README.md).
set -eu
cd "$(dirname "$0")"
: "${HAX_DIR:?set HAX_DIR to the hax checkout}"
lib=$HAX_DIR/hax-lib/proof-libs/proverif
ex=${1:-../../../target/hax/enrollment}
steps=${STEPS:-2}

# removal.pv's queries in order: no removal without a leaked key unless the
# clock went back (true), no removal without a leaked key at all (expected
# false; ProVerif finds derivations, but can't turn them into traces, see
# README.md: unknown), the device can renew (reachability; likewise
# unknown)
expected=${EXPECTED:-"true unknown unknown"}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
m4 -P -DSTEPS="$steps" roles.m4.pvl > "$work/roles.pvl"
cp enroll.pvl "$work/enroll.pvl"
cp "$ex/lib.pvl" "$work/lib.pvl"
./small_nats.py "$lib/primitives.pvl" "$work/primitives.pvl" "${TIMES:-3}"
echo "== removal.pv ($steps steps)"
out=$(cd "$work" && timeout "${TIMEOUT:-3600}" proverif -lib primitives \
  -lib "$lib/result" -lib "$lib/cryptolib" -lib enroll -lib lib -lib roles \
  "$OLDPWD/removal.pv") || { printf '%s\n' "$out" | tail -40; exit 1; }
printf '%s\n' "$out" | grep '^RESULT [^(]'
got=$(printf '%s\n' "$out" | grep '^RESULT [^(]' | grep -oE '(is (true|false)|cannot be proved)' \
  | sed 's/is //; s/cannot be proved/unknown/' | xargs)
if [ "$got" != "$expected" ]; then
  echo "expected verdicts: $expected"
  echo "got:               $got"
  exit 1
fi
