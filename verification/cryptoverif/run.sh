#!/bin/sh
# Runs all CryptoVerif proofs (see README.md). Each run is limited to two
# minutes; all of them together take about 20 seconds.
#
# Usage: CRYPTOVERIF_DIR=/path/to/cryptoverif2.13 ./run.sh
# (the directory with the cryptoverif binary and its libraries, including
# pq.ocvl). Generated models and CryptoVerif's output go to out/.
#
# Expects "All queries proved" for every proof and "Could not prove" for the
# sanity runs, where every component's secrets are given to the adversary.
set -u
cd "$(dirname "$0")"
: "${CRYPTOVERIF_DIR:?set CRYPTOVERIF_DIR to the CryptoVerif directory}"
fail=0
mkdir -p out

run() { # model name expect lib proof-file m4-defines...
    model=$1 name=$2 expect=$3 lib=$4 proof=$5
    shift 5
    p=""
    [ "$proof" != - ] && p=$(cat "proofs/$proof")
    m4 "$@" -D PROOF="$p" "$model" > "out/$name.ocv" || exit 1
    timeout 120 "$CRYPTOVERIF_DIR/cryptoverif" -lib "$CRYPTOVERIF_DIR/$lib" \
        "out/$name.ocv" > "out/$name.out" 2>&1
    if [ "$expect" = proved ]; then
        if grep -q "^RESULT Could not" "out/$name.out" ||
            ! grep -q "^All queries proved" "out/$name.out"; then
            echo "FAIL  $name"
            fail=1
        else
            echo "ok    $name"
        fi
    else
        if grep -q "^RESULT Could not" "out/$name.out"; then
            echo "ok    $name (not proved, as expected)"
        else
            echo "FAIL  $name (should not be proved)"
            fail=1
        fi
    fi
}

# NH principals in both roles
m=handshake.m4.ocv
run $m kem_secret_i  proved pq      kem_secret_i.txt -D GOOD=KEM -D SECRET_I
run $m kem_secret_r  proved pq      kem_secret_r.txt -D GOOD=KEM -D SECRET_R
run $m kem_agreement proved pq      agreement.txt    -D GOOD=KEM -D AGREEMENT_RUN
run $m psk_secret_i  proved pq      -                -D GOOD=PSK -D SECRET_I
run $m psk_secret_r  proved pq      -                -D GOOD=PSK -D SECRET_R
run $m psk_agreement proved pq      agreement.txt    -D GOOD=PSK -D AGREEMENT_RUN
run $m dh_secret_i   proved default dh_secret_i.txt  -D GOOD=DH  -D SECRET_I
run $m dh_secret_r   proved default dh_secret_r.txt  -D GOOD=DH  -D SECRET_R
run $m dh_agreement  proved default agreement.txt    -D GOOD=DH  -D AGREEMENT_RUN
run $m none_secret_i fails  pq      -                -D GOOD=NONE -D SECRET_I
run $m none_secret_r fails  pq      -                -D GOOD=NONE -D SECRET_R

# one initiator identity A, one responder identity B (simpler games, tighter
# bounds)
m=handshake_two_party.m4.ocv
run $m two_party_kem_secret_i  proved pq      two_party_kem_secret_i.txt -D GOOD=KEM -D SECRET_I
run $m two_party_kem_secret_r  proved pq      two_party_kem_secret_r.txt -D GOOD=KEM -D SECRET_R
run $m two_party_kem_agreement proved pq      two_party_agreement.txt    -D GOOD=KEM -D AGREEMENT_RUN
run $m two_party_psk_secret_i  proved pq      -                          -D GOOD=PSK -D SECRET_I
run $m two_party_psk_secret_r  proved pq      -                          -D GOOD=PSK -D SECRET_R
run $m two_party_psk_agreement proved pq      two_party_agreement.txt    -D GOOD=PSK -D AGREEMENT_RUN
run $m two_party_dh_secret_i   proved default two_party_dh_secret_i.txt  -D GOOD=DH  -D SECRET_I
run $m two_party_dh_secret_r   proved default two_party_dh_secret_r.txt  -D GOOD=DH  -D SECRET_R
run $m two_party_dh_agreement  proved default two_party_agreement.txt    -D GOOD=DH  -D AGREEMENT_RUN
run $m two_party_none_secret_i fails  pq      -                          -D GOOD=NONE -D SECRET_I
run $m two_party_none_secret_r fails  pq      -                          -D GOOD=NONE -D SECRET_R

exit $fail
