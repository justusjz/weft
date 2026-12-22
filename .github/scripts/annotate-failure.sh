#!/bin/bash
# Run a command for at most 15 minutes (or $LIMIT seconds); if it fails or hangs, report the
# important lines of its output as error annotations, which can be read
# through GitHub's API without a token (unlike job logs), then fail. At most
# 10 annotations per step. (macOS has no `timeout`: perl's alarm instead.)
set -o pipefail
log=$(mktemp)
if perl -e 'alarm shift; exec @ARGV' "${LIMIT:-900}" "$@" 2>&1 | tee "$log"; then
    exit 0
fi
{
    grep -E '^(error|warning)(\[|:)|^/.*: error: |^ +--> |^test .* FAILED|panicked at|^---- |running for over' "$log" | head -60
    echo "--- end of the output:"
    tail -50 "$log"
} > "$log.summary"
split -l 12 "$log.summary" "$log.part."
n=0
for part in "$log".part.*; do
    n=$((n + 1))
    [ "$n" -gt 10 ] && break
    # workflow commands encode newlines as %0A (and % itself as %25)
    message=$(sed -e 's/%/%25/g' "$part" | awk '{printf "%s%%0A", $0}')
    echo "::error title=output part $n::$message"
done
exit 1
