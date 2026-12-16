#!/bin/sh
# Extracts the handshake core (src/controlplane/handshake.rs) into a ProVerif
# model with hax (see README.md), into target/hax/proverif (or the directory
# given as the first argument). The items left out here are modelled by hand
# in weft.pvl.
set -eu
cd "$(dirname "$0")/../.."
out=${1:-$PWD/target/hax/proverif}
H=weft::controlplane::handshake
I="-** +!$H::**"
for item in 'wire::**' 'callbacks::**' respond aead_ids choose_aead address \
    message_version reject_reason_text 'tests::**'; do
  I="$I -$H::$item"
done
# types of other modules whose fields the core reads
I="$I +:weft::controlplane::psk::PskConfig +:weft::controlplane::cert::Tbs"
I="$I +:weft::controlplane::kem::DataKeys"
cargo hax -C --lib \; into -i "$I" --output-dir "$out" proverif \
  --keep-trait-calls "$H::ResponderPolicy::**"
