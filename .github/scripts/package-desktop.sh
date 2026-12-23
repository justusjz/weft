#!/bin/bash
# Package the desktop app as a .deb and an .rpm (see
# desktop/linux/nfpm.yaml), into assets/, as package-linux.sh does for Weft
# itself:
#
#   package-desktop.sh <version> <binary> <arch: amd64 or arm64>
set -euo pipefail
version="$1"
binary="$2"
arch="$3"
mkdir -p assets
export WEFT_VERSION="$version" WEFT_BINARY="$binary" WEFT_ARCH="$arch"
# how both write a pre-release: before the release
export WEFT_VERSION_DEB="${version/-/\~}"
SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)"
export SOURCE_DATE_EPOCH
for packager in deb rpm; do
    nfpm package --config desktop/linux/nfpm.yaml --packager "$packager" --target assets/ >&2
done
ls -l assets >&2
