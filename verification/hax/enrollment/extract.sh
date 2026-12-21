#!/bin/sh
# Extracts the enrollment protocol's decisions (the server's on a request's
# key, crates/weft-enroll/src/server.rs, and the client's on which request
# comes next, src/enroll/agent.rs) into a ProVerif model with hax (see
# README.md), into target/hax/enrollment (or the directory given as the
# first argument). What's left out here is modelled by hand in enroll.pvl.
set -eu
cd "$(dirname "$0")/../../.."
out=${1:-$PWD/target/hax/enrollment}
S=weft::weft_enroll::server
I="-** +$S::key_verdict +!weft::enroll::agent::renews"
# modelled by hand: the challenges' MAC and bytes, the lifetime, and
# fingerprints
for item in "$S::split_challenge" "$S::same_mac" "$S::recent" \
    "$S::*::mac" \
    'weft::weft_enroll::sign::**'; do
  I="$I -$item"
done
# types whose fields the decisions read
I="$I +:weft::weft_enroll::sign::PublicKey +:weft::weft_enroll::storage::KeyUse"
cargo hax -C --lib \; into -i "$I" --output-dir "$out" proverif
