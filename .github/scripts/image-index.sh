#!/bin/bash
# Merge the Docker image's builds for each architecture, pushed by digest
# (see release.yml), into one multi-architecture index, push that by digest
# too, and print its digest:
#
#   image-index.sh IMAGE DIGEST...    e.g. ghcr.io/justusjz/weft sha256:...
#
# Each build is an index itself (buildx pushes the image together with its
# attestation manifest that way), so the new index lists all of their
# entries, unchanged and in the order given. `docker buildx imagetools
# create` merges the same way, but can only push to a tag, and nothing may
# point to the image before the release is published (see publish.yml). The
# index is written here, so its digest is known before pushing, and checked
# against the registry's afterwards.
#
# Needs regctl, logged in (see install-tools.sh), and jq. Also works with
# regctl's ocidir:// references, for trying it locally.
set -euo pipefail
image="$1"
shift
index_type=application/vnd.oci.image.index.v1+json
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
parts=()
for digest in "$@"; do
    if ! [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
        echo "not a digest: $digest" >&2
        exit 1
    fi
    part="$dir/${#parts[@]}.json"
    regctl manifest get --format raw-body "$image@$digest" > "$part"
    if [ "sha256:$(sha256sum < "$part" | cut -d' ' -f1)" != "$digest" ]; then
        echo "$image@$digest: the registry returned something else" >&2
        exit 1
    fi
    type=$(jq -r .mediaType "$part")
    if [ "$type" != "$index_type" ]; then
        echo "$image@$digest is a $type, not an index" >&2
        exit 1
    fi
    parts+=("$part")
done
jq -cj -s --arg type "$index_type" \
    '{schemaVersion: 2, mediaType: $type, manifests: (map(.manifests) | add)}' \
    "${parts[@]}" > "$dir/index.json"
# each platform once (attestation manifests are unknown/unknown)
platforms=$(jq -r '[.manifests[].platform | select(.os != "unknown") | "\(.os)/\(.architecture)\(if .variant then "/" + .variant else "" end)"] | join(" ")' "$dir/index.json")
if [ -z "$platforms" ] || [ -n "$(tr ' ' '\n' <<< "$platforms" | sort | uniq -d)" ]; then
    echo "the index's platforms aren't distinct: $platforms" >&2
    exit 1
fi
expected="sha256:$(sha256sum < "$dir/index.json" | cut -d' ' -f1)"
pushed=$(regctl manifest put --by-digest --content-type "$index_type" \
    --format '{{.Manifest.GetDescriptor.Digest}}' "$image" < "$dir/index.json")
if [ "$pushed" != "$expected" ]; then
    echo "pushed $pushed, expected $expected" >&2
    exit 1
fi
jq . "$dir/index.json" >&2
echo "platforms: $platforms" >&2
echo "$expected"
