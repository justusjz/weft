#!/bin/bash
# Write an SPDX SBOM for a release binary (or a directory of them, for the
# Android app's libraries), from the dependency lists cargo-auditable
# embedded in them, and print what it lists, so that it can be checked in
# the job's output:
#
#   .github/scripts/sbom.sh PATH OUT.spdx.json VERSION
#
# Needs Syft (see install-tools.sh).
set -euo pipefail
path="$1"
out="$2"
version="$3"
if [ -d "$path" ]; then source="dir:$path"; else source="file:$path"; fi
syft scan "$source" --quiet --source-name weft --source-version "$version" -o "spdx-json=$out"
# Windows runners have python, not python3
python=$(command -v python3 || command -v python)
"$python" - "$out" >&2 <<'PY'
import json, os, sys
packages = json.load(open(sys.argv[1])).get("packages", [])
# once each: the Android app has the same crates in a library per ABI
crates = sorted({
    p["name"] + " " + p.get("versionInfo", "")
    for p in packages
    if any(r.get("referenceLocator", "").startswith("pkg:cargo/") for r in p.get("externalRefs", []))
})
print(f"{sys.argv[1]}: {len(crates)} crates")
for crate in crates[:10]:
    print(f"  {crate}")
if len(crates) > 10:
    print("  ...")
# in a workflow, also as a notice, which can be read without the job's log
if os.environ.get("GITHUB_ACTIONS") == "true":
    shown = ", ".join(crates[:12]) + (", ..." if len(crates) > 12 else "")
    sys.stdout.write(f"::notice title={os.path.basename(sys.argv[1])}::{len(crates)} crates: {shown}\n")
PY
