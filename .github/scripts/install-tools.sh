#!/bin/bash
# Install what the release builds need besides Rust, if not there yet:
# - cargo-auditable, which embeds the dependency list (from Cargo.lock) in
#   the binaries, so that scanners and `cargo audit bin` can read it; the
#   same version as in the Dockerfile, from crates.io with its own lock file
# - Syft, which turns those lists into SBOMs (see sbom.sh)
# - nFPM, which builds the .deb and .rpm packages (see package-linux.sh);
#   Linux only
# - regctl, which pushes the Docker image's multi-architecture index by
#   digest (see image-index.sh); Linux only
# Syft, nFPM and regctl are their release files for this platform (archives,
# or regctl's plain binary), checked against the SHA-256 pinned here (from
# their published checksums) before anything is unpacked or run. To update
# one, change its version and all its hashes together.
#
#   install-tools.sh [tool...]    the tools named (cargo-auditable, syft,
#                                 nfpm, regctl), or cargo-auditable and Syft
#
# Run with bash (also Git Bash on Windows) in a workflow: adds the tools'
# directories to the job's PATH.
set -euo pipefail
if [ $# -eq 0 ]; then
    set -- cargo-auditable syft
fi
platform="$(uname -s)-$(uname -m)"

# Download $url to $dir/$file, check it against $sum, and unpack $exe from it
# (unless it is there already; if $file is $exe, it is the binary itself),
# and add $dir to the PATH.
fetch() {
    local dir="$1" file="$2" sum="$3" url="$4" exe="$5"
    if [ ! -x "$dir/$exe" ]; then
        mkdir -p "$dir"
        curl -sSfL -o "$dir/$file" "$url"
        if command -v sha256sum >/dev/null; then
            echo "$sum  $dir/$file" | sha256sum -c -
        else
            echo "$sum  $dir/$file" | shasum -a 256 -c -
        fi
        case "$file" in
            "$exe")
                chmod 755 "$dir/$exe" ;;
            *.zip)
                # Windows runners have python, not python3
                python=$(command -v python3 || command -v python)
                "$python" -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extract(sys.argv[3], sys.argv[2])' "$dir/$file" "$dir" "$exe" ;;
            *)
                tar -xzf "$dir/$file" -C "$dir" "$exe" ;;
        esac
    fi
    if [ -n "${GITHUB_PATH:-}" ]; then
        echo "$dir" >> "$GITHUB_PATH"
    fi
}

syft() {
    local version=1.57.2 file sum exe=syft
    case "$platform" in
        Linux-x86_64)
            file="syft_${version}_linux_amd64.tar.gz"
            sum=ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b ;;
        Linux-aarch64)
            file="syft_${version}_linux_arm64.tar.gz"
            sum=8efe605309c98798e1ee0cffdcf8c05ca26819b4cd44c0b03650f1e963e9bdb6 ;;
        Darwin-x86_64)
            file="syft_${version}_darwin_amd64.tar.gz"
            sum=73c6100bc43fbcc1c99aed3428d859c6289c4076be7e296dde7e427324c15908 ;;
        MINGW*-x86_64 | MSYS*-x86_64)
            file="syft_${version}_windows_amd64.zip"
            sum=0a10e03ffd124c304fd7e7491262dba2e5f68eb12378b106d7525146675b2e3a
            exe=syft.exe ;;
        *)
            echo "no pinned Syft for $platform" >&2
            exit 1 ;;
    esac
    fetch "${RUNNER_TEMP:-/tmp}/syft-$version" "$file" "$sum" \
        "https://github.com/anchore/syft/releases/download/v$version/$file" "$exe"
}

nfpm() {
    local version=2.49.1 file sum
    case "$platform" in
        Linux-x86_64)
            file="nfpm_${version}_Linux_x86_64.tar.gz"
            sum=381db5efc5b65219f14b91aae0493577191ac399d1108abd5d1387a6ff900dd6 ;;
        Linux-aarch64)
            file="nfpm_${version}_Linux_arm64.tar.gz"
            sum=c28f963b7fca909f4cd26d2b3b0103bd091dcf528850e82bda9beb6ffd610a6d ;;
        *)
            echo "no pinned nFPM for $platform" >&2
            exit 1 ;;
    esac
    fetch "${RUNNER_TEMP:-/tmp}/nfpm-$version" "$file" "$sum" \
        "https://github.com/goreleaser/nfpm/releases/download/v$version/$file" nfpm
}

# no checksum file: the hashes are the release assets' digests GitHub lists
regctl() {
    local version=v0.12.0 file sum
    case "$platform" in
        Linux-x86_64)
            file=regctl-linux-amd64
            sum=5d29de7d03b04b50e03d7504bf57430d0d0cb434ffa126989b09960f1b0180e4 ;;
        Linux-aarch64)
            file=regctl-linux-arm64
            sum=e9fff169d2e659241f04d385306d1c2bf057d2e0de607367c9f7506c9787014d ;;
        *)
            echo "no pinned regctl for $platform" >&2
            exit 1 ;;
    esac
    fetch "${RUNNER_TEMP:-/tmp}/regctl-$version" "$file" "$sum" \
        "https://github.com/regclient/regclient/releases/download/$version/$file" "$file"
    # the name the scripts call it by
    ln -sf "$file" "${RUNNER_TEMP:-/tmp}/regctl-$version/regctl"
}

for tool in "$@"; do
    case "$tool" in
        cargo-auditable)
            cargo auditable --version >/dev/null 2>&1 || cargo install --locked cargo-auditable@0.7.8 ;;
        syft) syft ;;
        nfpm) nfpm ;;
        regctl) regctl ;;
        *)
            echo "unknown tool: $tool" >&2
            exit 1 ;;
    esac
done
