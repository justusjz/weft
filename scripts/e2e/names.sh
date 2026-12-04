#!/bin/sh
# End-to-end test of host names in [hosts]: like nodes.sh, but A knows B
# only by name, from an /etc/hosts bind-mounted in a mount namespace. The
# name first points to a wrong address; it's corrected while A runs, and
# the failed handshake makes A look it up again.
#
# The resolver switches to user nobody (65534), so the user namespace needs
# subordinate IDs (/etc/subuid, /etc/subgid), and a mount namespace for
# /etc/hosts:
#
#   cargo build --release
#   unshare --map-auto --map-root-user -n -m scripts/e2e/names.sh target/release/weft
#
# This shell's network namespace is A; B is a child namespace.
set -e
BIN=$(realpath "$1")
WORK=$(mktemp -d)
cd "$WORK"
umask 022
"$BIN" ca --unencrypted --name "e2e CA" >/dev/null
for n in a b; do
  "$BIN" keygen --out $n >/dev/null
done
"$BIN" sign --ca-key ca.key --public-key a.pub --name a --address fd00::1 --groups test >/dev/null
"$BIN" sign --ca-key ca.key --public-key b.pub --name b --address fd00::2 --groups test >/dev/null
for n in a b; do
  if [ $n = a ]; then peer=fd00::2; host=b.weft.test; else peer=fd00::1; host=10.9.0.1; fi
  cat > $n.toml <<CONF
listen = "[::]:4242"
certificate = "$WORK/$n.crt"
key = "$WORK/$n.key"
ca = ["$WORK/ca.crt"]
lock_memory = false

[hosts]
"$peer" = ["$host:4242"]

[[inbound]]
proto = "icmp"
CONF
done

# only files: systemd-resolved, outside this mount namespace, wouldn't see
# our /etc/hosts
printf 'hosts: files\n' > nsswitch.conf
printf '127.0.0.1 localhost\n10.9.0.99 b.weft.test\n' > hosts
mount --bind nsswitch.conf /etc/nsswitch.conf
mount --bind hosts /etc/hosts

unshare -n sleep 1000 &
BPID=$!
sleep 0.2
inb() { nsenter -t $BPID -n -- "$@"; }
ip link add va type veth peer name vb
ip link set vb netns $BPID
ip addr add 10.9.0.1/24 dev va; ip link set va up; ip link set lo up
inb ip addr add 10.9.0.2/24 dev vb; inb ip link set vb up; inb ip link set lo up
"$BIN" run --config a.toml 2>a.log &
A=$!
inb "$BIN" run --config b.toml 2>b.log &
B=$!
sleep 1

result=0
echo "--- wrong address: no answer"
if ping -6 -c 2 -W 1 fd00::2 >/dev/null; then
  echo "FAIL: B answered at the wrong address"; result=1
fi
# overwrite in place: the bind mount keeps the inode
printf '127.0.0.1 localhost\n10.9.0.2 b.weft.test\n' > hosts
echo "--- corrected: A looks the name up again after the handshake fails"
ok=
for _ in $(seq 60); do
  if ping -6 -c 1 -W 1 fd00::2 >/dev/null; then ok=1; break; fi
done
if [ -n "$ok" ]; then
  echo "OK: B reached by name"
else
  echo "FAIL: B not reached"; result=1
fi

echo "--- the resolver runs as nobody:"
ps -o user=,comm=,args= -C weft-resolver | grep "^nobody" || { echo "FAIL: no resolver running as nobody"; result=1; }

kill $A $B 2>/dev/null || true
pkill -f "[w]eft run --config" || true
kill $BPID 2>/dev/null || true
wait 2>/dev/null || true
echo "--- a.log"; cat a.log; echo "--- b.log"; cat b.log
exit $result
