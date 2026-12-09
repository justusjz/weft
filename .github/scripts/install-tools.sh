#!/bin/bash
# Install what the release builds need besides Rust, if not there yet:
# - cargo-auditable, which embeds the dependency list (from Cargo.lock) in
#   the binaries, so that scanners and `cargo audit bin` can read it; the
#   same version as in the Dockerfile, from crates.io with its own lock file
# - Syft, which turns those lists into SBOMs (see sbom.sh): its release
#   archive for this platform, checked against the SHA-256 pinned here
#   (from Syft's published checksums) before anything is unpacked. To
#   update it, change the version and all three hashes together.
# Run with bash (also Git Bash on Windows) in a workflow: adds Syft's
# directory to the job's PATH. With the argument "syft", only Syft.
set -euo pipefail
if [ "${1:-}" != syft ]; then
    cargo auditable --version >/dev/null 2>&1 || cargo install --locked cargo-auditable@0.7.8
fi

version=1.57.2
case "$(uname -s)-$(uname -m)" in
    Linux-x86_64)
        file="syft_${version}_linux_amd64.tar.gz"
        sum=ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b ;;
    Darwin-x86_64)
        file="syft_${version}_darwin_amd64.tar.gz"
        sum=73c6100bc43fbcc1c99aed3428d859c6289c4076be7e296dde7e427324c15908 ;;
    MINGW*-x86_64 | MSYS*-x86_64)
        file="syft_${version}_windows_amd64.zip"
        sum=0a10e03ffd124c304fd7e7491262dba2e5f68eb12378b106d7525146675b2e3a ;;
    *)
        echo "no pinned Syft for $(uname -s) $(uname -m)" >&2
        exit 1 ;;
esac
dir="${RUNNER_TEMP:-/tmp}/syft-$version"
if [ ! -x "$dir/syft" ] && [ ! -x "$dir/syft.exe" ]; then
    mkdir -p "$dir"
    curl -sSfL -o "$dir/$file" "https://github.com/anchore/syft/releases/download/v$version/$file"
    if command -v sha256sum >/dev/null; then
        echo "$sum  $dir/$file" | sha256sum -c -
    else
        echo "$sum  $dir/$file" | shasum -a 256 -c -
    fi
    case "$file" in
        *.zip)
            # Windows runners have python, not python3
            python=$(command -v python3 || command -v python)
            "$python" -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extract("syft.exe", sys.argv[2])' "$dir/$file" "$dir" ;;
        *)
            tar -xzf "$dir/$file" -C "$dir" syft ;;
    esac
fi
if [ -n "${GITHUB_PATH:-}" ]; then
    echo "$dir" >> "$GITHUB_PATH"
fi
