#!/bin/bash
# Build weft for macOS as a universal binary (Intel and Apple silicon) and
# package it: assets/weft-<version>-macos.tar.gz, and its SBOM next to it
# (.spdx.json). Run on a macOS runner, by the release workflow and, to keep
# it working, by CI, after install-tools.sh. Prints the package's name on
# its last line.
#
# As close to reproducible as macOS's tools allow: fixed file order, owner
# and times (the commit's), no extended attributes, and no name or time in
# the gzip header.
set -euo pipefail
version="$1"
name="weft-$version-macos"
targets=(x86_64-apple-darwin aarch64-apple-darwin)
# the oldest macOS that Rust supports on Apple silicon, for both
export MACOSX_DEPLOYMENT_TARGET=11.0
for target in "${targets[@]}"; do
    rustup target add "$target" >&2
    cargo auditable build --release --locked --target "$target" >&2
done
rm -rf "assets" "$name"
mkdir "assets" "$name"
lipo -create -output "$name/weft" target/*-apple-darwin/release/weft
lipo -info "$name/weft" >&2
cp LICENSE README.md "$name/"
chmod 755 "$name/weft"
chmod 644 "$name/LICENSE" "$name/README.md"
stamp=$(date -r "$(git log -1 --format=%ct)" +%Y%m%d%H%M.%S)
touch -t "$stamp" "$name" "$name/weft" "$name/LICENSE" "$name/README.md"
# bsdtar: the directory without recursing, then its files in a fixed order
tar --format ustar --uid 0 --gid 0 --numeric-owner --no-xattrs --no-mac-metadata \
    -cf - -n "$name" "$name/LICENSE" "$name/README.md" "$name/weft" \
    | gzip -9n > "assets/$name.tar.gz"
# from the universal binary, which has both architectures' lists
"$(dirname "$0")/sbom.sh" "$name/weft" "assets/$name.spdx.json" "$version"
shasum -a 512 "assets/$name.tar.gz" >&2
echo "$name"
