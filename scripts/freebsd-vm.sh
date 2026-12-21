#!/bin/sh
# A FreeBSD VM for building and testing Weft, here and in CI: the official
# cloud image (checked against its pinned SHA512), in QEMU with KVM, set up
# through cloud-init (FreeBSD's nuageinit) for root logins with a key of
# its own. Its ssh port is forwarded to the host's localhost.
#
#   scripts/freebsd-vm.sh start          # boot (downloads the image once)
#   scripts/freebsd-vm.sh setup          # install Rust and Python
#   scripts/freebsd-vm.sh ssh [command]  # as root
#   scripts/freebsd-vm.sh sync           # copy the checkout to /root/weft
#   scripts/freebsd-vm.sh stop
#
# Environment: FREEBSD_VM_VERSION (15.1 or 14.5, default 15.1),
# FREEBSD_VM_DIR (default ~/.cache/weft-freebsd-vm), FREEBSD_VM_PORT
# (default 2422), FREEBSD_VM_CPUS, FREEBSD_VM_MEM (MiB), FREEBSD_VM_DNS
# (a DNS server for the VM, where QEMU's finds none).
set -eu

VERSION=${FREEBSD_VM_VERSION:-15.1}
case $VERSION in
15.1) SHA512=bea82b91a983a20eb7ecdc6f11c1006d394ebbc5668b7f0ecdecf5a54fc5f9ea3a8384fc9f74a6611a9b08c183fa953327147ebfaa0de199fd015e67dd1e608a ;;
14.5) SHA512=6778efae749f3a7ba2c6c953e15db9dcc633b51ce824bd8e6f2b0d9f447222555e75329fa89eec8b600aee62f5856335ac8a7a3273a2018a92c7715074b03b4b ;;
*)
	echo "unknown FreeBSD version $VERSION" >&2
	exit 2
	;;
esac
IMAGE=FreeBSD-$VERSION-RELEASE-amd64-BASIC-CLOUDINIT-ufs.qcow2
URL=https://download.freebsd.org/releases/VM-IMAGES/$VERSION-RELEASE/amd64/Latest/$IMAGE.xz

DIR=${FREEBSD_VM_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/weft-freebsd-vm}
# the VM's own files (disk, cloud-init drive, console log)
RUN=$DIR/$VERSION
PORT=${FREEBSD_VM_PORT:-2422}
CPUS=${FREEBSD_VM_CPUS:-$(nproc)}
MEM=${FREEBSD_VM_MEM:-8192}
KEY=$DIR/id_ed25519
SSH_OPTS="-i $KEY -p $PORT -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5"

vm_ssh() {
	# shellcheck disable=SC2086
	ssh $SSH_OPTS root@localhost "$@"
}

start() {
	mkdir -p "$DIR"
	if [ ! -f "$DIR/$IMAGE" ]; then
		curl -fsSL --retry 5 --retry-all-errors -o "$DIR/$IMAGE.xz.part" "$URL"
		echo "$SHA512  $DIR/$IMAGE.xz.part" | sha512sum -c --quiet
		xz -dc "$DIR/$IMAGE.xz.part" >"$DIR/$IMAGE.part"
		mv "$DIR/$IMAGE.part" "$DIR/$IMAGE"
		rm "$DIR/$IMAGE.xz.part"
	fi
	[ -f "$KEY" ] || ssh-keygen -q -t ed25519 -N "" -C weft-freebsd-vm -f "$KEY"
	stop
	mkdir -p "$RUN"
	# a fresh disk on top of the image, each time
	rm -f "$RUN/disk.qcow2"
	qemu-img create -q -f qcow2 -F qcow2 -b "$DIR/$IMAGE" "$RUN/disk.qcow2" 30G
	# the NoCloud drive: a FAT file system labelled CIDATA, which QEMU
	# makes from a directory (writable: FreeBSD mounts it so)
	rm -rf "$RUN/cidata"
	mkdir "$RUN/cidata"
	printf 'instance-id: weft-%s\nlocal-hostname: weft-freebsd\n' "$(date +%s)" >"$RUN/cidata/meta-data"
	cat >"$RUN/cidata/user-data" <<EOF
#!/bin/sh
mkdir -p /root/.ssh
chmod 700 /root/.ssh
echo '$(cat "$KEY.pub")' >/root/.ssh/authorized_keys
chmod 600 /root/.ssh/authorized_keys
printf 'PermitRootLogin prohibit-password\nUseDNS no\n' >>/etc/ssh/sshd_config
sysrc sshd_enable=YES
EOF
	# QEMU's resolver forwards to the host's resolv.conf, which may have
	# no servers (e.g. with systemd-resolved through NSS)
	if [ -n "${FREEBSD_VM_DNS:-}" ]; then
		cat >>"$RUN/cidata/user-data" <<EOF
echo 'resolv_conf=/dev/null' >/etc/resolvconf.conf
echo 'nameserver $FREEBSD_VM_DNS' >/etc/resolv.conf
EOF
	fi
	qemu-system-x86_64 -enable-kvm -cpu host -smp "$CPUS" -m "$MEM" \
		-drive file="$RUN/disk.qcow2",if=virtio,format=qcow2 \
		-drive driver=vvfat,dir="$RUN/cidata",label=CIDATA,rw=on,if=virtio \
		-netdev user,id=net0,hostfwd=tcp:127.0.0.1:"$PORT"-:22 \
		-device virtio-net-pci,netdev=net0 \
		-display none -serial file:"$RUN/console.log" \
		-pidfile "$RUN/qemu.pid" -daemonize
	for _ in $(seq 120); do
		if vm_ssh true 2>/dev/null; then
			return 0
		fi
		sleep 5
	done
	echo "the VM didn't come up; see $RUN/console.log" >&2
	exit 1
}

stop() {
	if [ -f "$RUN/qemu.pid" ]; then
		kill "$(cat "$RUN/qemu.pid")" 2>/dev/null || true
		rm -f "$RUN/qemu.pid"
	fi
}

# What building and testing needs.
setup() {
	vm_ssh 'env ASSUME_ALWAYS_YES=yes pkg install -q rust python3 >/dev/null && rustc --version'
}

# The checkout, as git sees it (tracked and untracked files, without
# ignored ones like target/), to /root/weft; its target/ stays.
sync() {
	cd "$(dirname "$0")/.."
	vm_ssh 'mkdir -p /root/weft && find /root/weft -mindepth 1 -maxdepth 1 ! -name target -exec rm -rf {} +'
	git ls-files -z --cached --others --exclude-standard |
		xargs -0 tar -cf - --no-recursion -- |
		vm_ssh 'tar -xf - -C /root/weft'
	# the server's web interface if built here (scripts/build-web.sh): for
	# WEFT_WEB_DIST=/root/weft/web/dist with --features server
	if [ -d web/dist ]; then
		tar -cf - web/dist | vm_ssh 'tar -xf - -C /root/weft'
	fi
}

case "${1:-}" in
start) start ;;
setup) setup ;;
stop) stop ;;
sync) sync ;;
ssh)
	shift
	vm_ssh "$@"
	;;
*)
	sed -n '2,17p' "$0" >&2
	exit 2
	;;
esac
