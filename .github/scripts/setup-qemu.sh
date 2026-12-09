#!/bin/bash
# Prepare an ubuntu runner for scripts/freebsd-vm.sh: QEMU, and access to
# KVM for the runner's user.
set -euo pipefail
echo 'KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS+="static_node=kvm"' \
    | sudo tee /etc/udev/rules.d/99-kvm.rules >/dev/null
sudo udevadm control --reload-rules
sudo udevadm trigger --name-match=kvm
sudo apt-get update -q
sudo apt-get install -yq --no-install-recommends qemu-system-x86 qemu-utils
