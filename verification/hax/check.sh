#!/bin/sh
# Runs ProVerif on the extracted model (target/hax/proverif, or the
# directory given as the first argument) with weft.pvl and roles.pvl, for
# each analysis (core.pv, psk.pv; or those named in ANALYSES), and compares
# the verdicts with the expected ones (see README.md).
set -eu
cd "$(dirname "$0")"
: "${HAX_DIR:?set HAX_DIR to the hax checkout}"
lib=$HAX_DIR/hax-lib/proof-libs/proverif
ex=${1:-../../target/hax/proverif}

# core.pv's queries in order: secrecy (initiator: both keys, responder: both
# keys), agreement (initiator, responder), no AEAD downgrade, agreement on
# all of message 2 (false: malleable signatures), both roles complete
# (reachability: false)
expected_core=${EXPECTED_core:-"true true true true true true true false false false"}
# psk.pv's: PSK agreement (initiator, responder), secrecy with the PSK
# (initiator: both keys, responder: both keys), PSK required (unreachable:
# true), PSK downgrade without signatures (false), both roles complete with
# the PSK (reachability: false)
expected_psk=${EXPECTED_psk:-"true true true true true true true false false false"}

./split.py "$ex/lib.pvl" "$ex"
status=0
for analysis in ${ANALYSES:-core psk}; do
  echo "== $analysis.pv"
  out=$(timeout 600 proverif -lib "$lib/primitives" -lib "$lib/result" \
    -lib "$lib/cryptolib" -lib "$ex/types" -lib weft -lib "$ex/functions" \
    -lib roles "$analysis.pv") || { printf '%s\n' "$out"; exit 1; }
  printf '%s\n' "$out" | grep '^RESULT [^(]'
  got=$(printf '%s\n' "$out" | grep '^RESULT [^(]' | grep -oE 'is (true|false)' | cut -d' ' -f2 | xargs)
  eval "expected=\$expected_$analysis"
  if [ "$got" != "$expected" ]; then
    echo "expected verdicts: $expected"
    echo "got:               $got"
    status=1
  fi
done
exit $status
