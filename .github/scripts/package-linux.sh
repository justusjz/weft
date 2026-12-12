#!/bin/bash
# Package a static Linux binary as a .deb and an .rpm (see
# dist/linux/nfpm.yaml), into assets/: weft-vpn_<version>-1_<arch>.deb and
# weft-vpn-<version>-1.<arch>.rpm, named as Debian and Fedora name packages.
# Run by the release workflow after `install-tools.sh nfpm`, from the
# repository's root:
#
#   package-linux.sh <version> <binary> <arch: amd64 or arm64>
#
# Reproducible, given the binary: all times are the commit's.
set -euo pipefail
version="$1"
binary="$2"
arch="$3"
mkdir -p assets
export WEFT_VERSION="$version" WEFT_BINARY="$binary" WEFT_ARCH="$arch"
SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)"
export SOURCE_DATE_EPOCH
for packager in deb rpm; do
    nfpm package --config dist/linux/nfpm.yaml --packager "$packager" --target assets/ >&2
done
ls -l assets >&2
