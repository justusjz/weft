#!/bin/sh
# Build the enrollment server's web interface (web/) into web/dist, for
# server builds that can't run npm themselves: then
#   WEFT_WEB_DIST=$PWD/web/dist cargo build --release --features server
# (e.g. in the FreeBSD VM: scripts/freebsd-vm.sh sync copies web/dist).
# Otherwise, build.rs does this by itself. Builds without the feature
# (the weft client) don't need it.
set -eu
cd "$(dirname "$0")/../web"
npm ci --ignore-scripts --no-audit --no-fund
npm run build
