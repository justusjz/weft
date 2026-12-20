#!/bin/sh
# Build the reference server's web interface (web/) into web/dist, for
# builds that can't run npm themselves: then
#   WEFT_WEB_DIST=$PWD/web/dist cargo build --release
# (e.g. in the FreeBSD VM, see .github/workflows/ci.yml). Otherwise,
# build.rs does this by itself.
set -eu
cd "$(dirname "$0")/../web"
npm ci --ignore-scripts --no-audit --no-fund
npm run build
