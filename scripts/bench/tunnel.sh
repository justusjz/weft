#!/bin/sh
# Throughput of one TCP flow through a tunnel between two test-mode
# instances (A sends, B receives) on this machine, connected by a veth pair,
# with each instance's CPU use per thread type, and optionally a perf
# profile of both. Needs no root, only user namespaces (and for PERF=1,
# kernel.perf_event_paranoid=-1, to see kernel samples too):
#
#   cargo build --release --features insecure-test-mode
#   unshare -Urn scripts/bench/tunnel.sh target/release/weft THREADS SECONDS PERF OUT [EXTRA_ARGS]
#   python3 -I scripts/bench/cpu.py OUT SECONDS
#   perf report -i OUT/b.perf --no-children --sort dso,sym --stdio -g none \
#     | python3 -I scripts/bench/perf_categories.py
#
# For readable profiles, build with frame pointers and line tables:
#   RUSTFLAGS="-C force-frame-pointers=yes" CARGO_PROFILE_RELEASE_DEBUG=line-tables-only
#
# EXTRA_ARGS go to both instances, e.g. "--aead aes-256-gcm" (test mode's
# default is ChaCha20-Poly1305); A_ARGS and B_ARGS from the environment to
# one of them each. MODE=receive makes A's client pull from B's server
# instead of sending to it, e.g. to have A's replies pass by conntrack:
#
#   MODE=receive A_ARGS="--firewall no-rules" unshare -Urn scripts/bench/tunnel.sh ...
#
# Both instances, client and server share this machine's cores, so many
# threads measure the machine as well.
set -e
BIN=$(realpath "$1"); THREADS=${2:-1}; SECS=${3:-5}; PERF=${4:-0}; OUT=${5:-$(mktemp -d)}; EXTRA=${6:-}
DIR=$(dirname "$(realpath "$0")")
mkdir -p "$OUT"
BLAST="$DIR/../../target/bench/blast"
if [ ! -x "$BLAST" ] || [ "$DIR/blast.c" -nt "$BLAST" ]; then
    mkdir -p "$(dirname "$BLAST")"
    cc -O2 -o "$BLAST" "$DIR/blast.c"
fi
unshare -n sleep 1000 &
BPID=$!
sleep 0.2
ip link add va type veth peer name vb
ip link set vb netns $BPID
ip addr add 10.9.0.1/24 dev va; ip link set va up; ip link set lo up
nsenter -t $BPID -n -- ip addr add 10.9.0.2/24 dev vb
nsenter -t $BPID -n -- ip link set vb up
nsenter -t $BPID -n -- ip link set lo up
COMMON="--insecure-static-key test --threads $THREADS $EXTRA"
MODE=${MODE:-send}
"$BIN" test-mode --overlay fd00::1 --peer fd00::2 --peer-endpoint 10.9.0.2:4242 $COMMON ${A_ARGS:-} 2>"$OUT/a.log" &
A=$!
# exec, so that $B and $S are the processes themselves, to measure and kill
( exec nsenter -t $BPID -n -- "$BIN" test-mode --overlay fd00::2 --peer fd00::1 --peer-endpoint 10.9.0.1:4242 $COMMON ${B_ARGS:-} 2>"$OUT/b.log" ) &
B=$!
sleep 1
( exec nsenter -t $BPID -n -- "$BLAST" server 5001 >"$OUT/server.log" ) &
S=$!
sleep 0.3
"$BLAST" client fd00::2 5001 $((SECS + 2)) "$MODE" >"$OUT/client.log" &
C=$!
# measure after a second of warm-up
sleep 1
snap() { for p in $A $B; do for t in /proc/$p/task/*; do echo "$p $(cat "$t/stat")"; done; done; }
snap >"$OUT/cpu0"
if [ "$PERF" = 1 ]; then
    perf record -q -g -F 1999 -p $A -o "$OUT/a.perf" -- sleep "$SECS" &
    P1=$!
    perf record -q -g -F 1999 -p $B -o "$OUT/b.perf" -- sleep "$SECS" &
    P2=$!
    wait $P1 $P2 || true
else
    sleep "$SECS"
fi
snap >"$OUT/cpu1"
wait $C || true
sleep 0.3
kill $S $A $B $BPID 2>/dev/null || true
wait 2>/dev/null || true
cat "$OUT/client.log"
echo "--- output in $OUT"
