#!/bin/bash
# Build weft for FreeBSD (amd64) in the FreeBSD VM (scripts/freebsd-vm.sh,
# started and set up before), and package it on this (Linux) machine:
# assets/weft-<version>-x86_64-freebsd.tar.gz, and its SBOM next to it
# (.spdx.json). Run by the release workflow and, to keep it working, by
# CI, after `install-tools.sh syft`, with the VM on FreeBSD 14.5: built on
# the oldest supported release, the binary runs on later ones too. Prints
# the package's name on its last line.
#
# Reproducible, given the binary: as the Linux tarball (fixed order, owner
# and times, the commit's; no name or time in the gzip header).
set -euo pipefail
version="$1"
name="weft-$version-x86_64-freebsd"
vm="$(dirname "$0")/../../scripts/freebsd-vm.sh"
# the same version as install-tools.sh and the Dockerfile
"$vm" ssh 'cargo auditable --version >/dev/null 2>&1 || cargo install --locked cargo-auditable@0.7.8' >&2
# the web interface, built here (no npm in the VM)
"$(dirname "$0")/../../scripts/build-web.sh" >&2
"$vm" sync
"$vm" ssh 'cd /root/weft && WEFT_WEB_DIST=/root/weft/web/dist cargo auditable build --release --locked' >&2
rm -rf "assets" "$name"
mkdir "assets" "$name"
"$vm" ssh 'cat /root/weft/target/release/weft' > "$name/weft"
"$vm" ssh 'freebsd-version; file /root/weft/target/release/weft; ldd /root/weft/target/release/weft' >&2
cp LICENSE README.md "$name/"
chmod 755 "$name/weft"
chmod 644 "$name/LICENSE" "$name/README.md"
tar --sort=name --owner=0 --group=0 --numeric-owner \
    --mtime="@$(git log -1 --format=%ct)" -cf - "$name" \
    | gzip -9n > "assets/$name.tar.gz"
"$(dirname "$0")/sbom.sh" "$name/weft" "assets/$name.spdx.json" "$version"
sha512sum "assets/$name.tar.gz" >&2
echo "$name"
