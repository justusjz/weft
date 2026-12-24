#!/bin/sh
# The vendored code (vendor/, see its README.md) is what its SHA256SUMS
# say: each tree (frodokem, hqc, ntruprime, wintun) lists every file in it,
# with its SHA-256. So a change to that code never comes without a change
# to the list, in the same commit, where a review sees it; and a file that
# was added or removed fails here too.
#
#   check-vendor.sh             check
#   check-vendor.sh --update    write the lists anew, after an update of the
#                               code (see vendor/README.md)
#
# Only the files git knows (tracked ones, and with --update new ones that
# aren't ignored); none has a space in its name.
set -eu
cd "$(dirname "$0")/../../vendor"
update=
[ "${1:-}" != --update ] || update=1
failed=0
for tree in */; do
  tree=${tree%/}
  files=$(cd "$tree" && LC_ALL=C git ls-files --cached ${update:+--others --exclude-standard} -- . |
    grep -vxF SHA256SUMS | LC_ALL=C sort)
  if [ -n "$update" ]; then
    (cd "$tree" && printf '%s\n' "$files" | tr '\n' '\0' | xargs -0 sha256sum -- > SHA256SUMS)
    continue
  fi
  if [ ! -f "$tree/SHA256SUMS" ]; then
    echo "vendor/$tree: no SHA256SUMS" >&2
    failed=1
    continue
  fi
  listed=$(sed 's/^[0-9a-f]\{64\}  //' "$tree/SHA256SUMS")
  if [ "$files" != "$listed" ]; then
    echo "vendor/$tree: SHA256SUMS doesn't list the files that are there:" >&2
    for file in $files; do
      printf '%s\n' "$listed" | grep -qxF -- "$file" || echo "  not listed: $file" >&2
    done
    for file in $listed; do
      printf '%s\n' "$files" | grep -qxF -- "$file" || echo "  listed, but not there: $file" >&2
    done
    failed=1
  fi
  (cd "$tree" && sha256sum -c --quiet --strict SHA256SUMS) >&2 || failed=1
done
exit $failed
