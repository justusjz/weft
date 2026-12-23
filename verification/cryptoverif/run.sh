#!/bin/sh
# Runs all CryptoVerif proofs (see README.md). Each run is limited to two
# minutes; all of them together take about two minutes.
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

m=handshake.m4.ocv
# both transcripts: suites 10 to 13 sign and MAC the messages themselves,
# suites 6 to 9 (HASHED) a hash of them; the same scripts prove both
for t in "" hashed_; do
v=""
[ "$t" = hashed_ ] && v="-D HASHED"
run $m ${t}kem_secret_i           proved pq      kem_secret_i.txt    -D GOOD=KEM -D SECRET_I $v
run $m ${t}kem_secret_r           proved pq      kem_secret_r.txt    -D GOOD=KEM -D SECRET_R $v
run $m ${t}kem_agreement          proved pq      agreement.txt       -D GOOD=KEM -D AGREEMENT_RUN $v
run $m ${t}psk_secret_i           proved pq      -                   -D GOOD=PSK -D SECRET_I $v
run $m ${t}psk_secret_r           proved pq      -                   -D GOOD=PSK -D SECRET_R $v
run $m ${t}psk_agreement          proved pq      agreement.txt       -D GOOD=PSK -D AGREEMENT_RUN $v
run $m ${t}dh_secret_i            proved default dh_secret_i.txt     -D GOOD=DH -D SECRET_I $v
run $m ${t}dh_secret_r            proved default dh_secret_r.txt     -D GOOD=DH -D SECRET_R $v
run $m ${t}dh_agreement           proved default agreement.txt       -D GOOD=DH -D AGREEMENT_RUN $v
run $m ${t}none_secret_i          fails  pq      -                   -D GOOD=NONE -D SECRET_I $v
run $m ${t}none_secret_r          fails  pq      -                   -D GOOD=NONE -D SECRET_R $v

# mutants (see the model): each must make the proof fail. The freshness,
# matching and signature mutants run with HIDE_EXCLUDED (the excluded
# responder sessions neither tested nor revealed), where the Diffie-Hellman
# scripts don't depend on the game's shape; mut_baseline_* check that the
# variant itself is proved. mut_match_i_dh needs the responder's script, as
# the mutant splits y in two. The partner mutants run on the model itself,
# with the PSK proofs (found automatically), and so do the ones that leave
# message 2 out of the HMACs.
h="-D HIDE_EXCLUDED"
run $m ${t}mut_baseline_dh_i      proved default mut_dh_secret_i.txt -D GOOD=DH -D SECRET_I $h $v
run $m ${t}mut_baseline_dh_r      proved default mut_dh_secret_r.txt -D GOOD=DH -D SECRET_R $h $v
run $m ${t}mut_i_nonfresh_dh      fails  default mut_dh_secret_i.txt -D GOOD=DH -D SECRET_I $h -D MUT_I_NONFRESH $v
run $m ${t}mut_r_nonfresh_dh      fails  default mut_dh_secret_r.txt -D GOOD=DH -D SECRET_R $h -D MUT_R_NONFRESH $v
run $m ${t}mut_match_i_dh         fails  default mut_dh_secret_r.txt -D GOOD=DH -D SECRET_I $h -D MUT_MATCH_M1 $v
run $m ${t}mut_match_r_dh         fails  default mut_dh_secret_r.txt -D GOOD=DH -D SECRET_R $h -D MUT_MATCH_M1 $v
run $m ${t}mut_no_rsig_agr        fails  pq      agreement.txt       -D GOOD=KEM -D AGREEMENT_RUN -D MUT_NO_RSIG $v
run $m ${t}mut_no_rsig_dh_i       fails  default mut_dh_secret_i.txt -D GOOD=DH -D SECRET_I $h -D MUT_NO_RSIG $v
run $m ${t}mut_no_isig_agr        fails  pq      agreement.txt       -D GOOD=KEM -D AGREEMENT_RUN -D MUT_NO_ISIG $v
run $m ${t}mut_no_isig_dh_r       fails  default mut_dh_secret_r.txt -D GOOD=DH -D SECRET_R $h -D MUT_NO_ISIG $v
run $m ${t}mut_partner_i_psk      fails  pq      -                   -D GOOD=PSK -D SECRET_I -D MUT_PARTNER_I $v
run $m ${t}mut_partner_r_psk      fails  pq      -                   -D GOOD=PSK -D SECRET_I -D MUT_PARTNER_R $v
run $m ${t}mut_hmac_m1_psk_i      fails  pq      -                   -D GOOD=PSK -D SECRET_I -D MUT_HMAC_M1 $v
run $m ${t}mut_hmac_m1_psk_r      fails  pq      -                   -D GOOD=PSK -D SECRET_R -D MUT_HMAC_M1 $v
done

# the composite signature (e.g. ML-DSA-65 + ECDSA P-384) is EUF-CMA if either
# component is
m=hybrid_signature.m4.ocv
run $m hybrid_sig_1           proved pq - -D GOOD=1
run $m hybrid_sig_2           proved pq - -D GOOD=2
run $m mut_hybrid_one_check_1 fails  pq - -D GOOD=1 -D MUT_ONE_CHECK
run $m mut_hybrid_one_check_2 fails  pq - -D GOOD=2 -D MUT_ONE_CHECK

exit $fail
