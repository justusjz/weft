#!/bin/sh
# End-to-end test of the data plane in insecure test mode: two Weft
# instances in separate network namespaces, connected by a veth pair, then
# one TCP flow through the tunnel. Needs no root, only user namespaces:
#
#   cargo build --release --features insecure-test-mode
#   unshare -Urn scripts/e2e/e2e.sh target/release/weft [THREADS] [SECONDS] [EXTRA_ARGS]
#
# This shell's network namespace is A; B is a child namespace.
set -e
BIN=$(realpath "$1"); THREADS=${2:-1}; SECS=${3:-5}; EXTRA=${4:-}
DIR=$(dirname "$(realpath "$0")")
LOGS=$(mktemp -d)
unshare -n sleep 1000 &
BPID=$!
sleep 0.2
inb() { nsenter -t $BPID -n -- "$@"; }
ip link add va type veth peer name vb
ip link set vb netns $BPID
ip addr add 10.9.0.1/24 dev va; ip link set va up; ip link set lo up
inb ip addr add 10.9.0.2/24 dev vb; inb ip link set vb up; inb ip link set lo up
COMMON="--insecure-static-key test --threads $THREADS $EXTRA"
"$BIN" test-mode --overlay fd00::1 --peer fd00::2 --peer-endpoint 10.9.0.2:4242 $COMMON 2>"$LOGS/a.log" &
A=$!
inb "$BIN" test-mode --overlay fd00::2 --peer fd00::1 --peer-endpoint 10.9.0.1:4242 $COMMON 2>"$LOGS/b.log" &
B=$!
sleep 1
ping -6 -c 3 -i 0.2 fd00::2 | tail -2
inb python3 -I "$DIR/tput.py" server 5001 &
S=$!
sleep 0.5
python3 -I "$DIR/tput.py" client fd00::2 5001 "$SECS"
sleep 0.5
# the bracket keeps these patterns from matching the shell running them
kill $S $A $B 2>/dev/null || true
pkill -f "[t]put.py server" || true
pkill -f "[w]eft test-mode" || true
kill $BPID 2>/dev/null || true
wait 2>/dev/null || true
echo "--- logs in $LOGS"
