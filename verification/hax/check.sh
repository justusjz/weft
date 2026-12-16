#!/bin/sh
# Runs ProVerif on the extracted model (target/hax/proverif, or the
# directory given as the first argument) with weft.pvl and analysis.pv,
# and compares the verdicts with the expected ones (see README.md).
set -eu
cd "$(dirname "$0")"
: "${HAX_DIR:?set HAX_DIR to the hax checkout}"
lib=$HAX_DIR/hax-lib/proof-libs/proverif
ex=${1:-../../target/hax/proverif}
# analysis.pv's queries in order: secrecy (initiator: both keys, responder:
# both keys), agreement (initiator, responder), no AEAD downgrade, the
# initiator agreeing on all of message 2 (false: malleable signatures), both
# roles complete (reachability: false)
expected=${EXPECTED:-"true true true true true true true false false false"}

./split.py "$ex/lib.pvl" "$ex"
out=$(timeout 600 proverif -lib "$lib/primitives" -lib "$lib/result" \
  -lib "$lib/cryptolib" -lib "$ex/types" -lib weft -lib "$ex/functions" \
  analysis.pv) || { printf '%s\n' "$out"; exit 1; }
printf '%s\n' "$out" | grep '^RESULT [^(]'
got=$(printf '%s\n' "$out" | grep '^RESULT [^(]' | grep -oE 'is (true|false)' | cut -d' ' -f2 | xargs)
if [ "$got" != "$expected" ]; then
  echo "expected verdicts: $expected"
  echo "got:               $got"
  exit 1
fi
