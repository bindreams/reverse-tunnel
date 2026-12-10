#!/usr/bin/env bash
# Usage: create-draft-release.sh <tag> <sha> <title> <notes> <dist-dir>
# Creates a draft release `<tag>` on commit <sha> holding every file of <dist-dir>, after checking that neither the tag
# nor a release for it exists and that the files match <dist-dir>/SHA256SUMS. Needs GH_TOKEN and GH_REPO, and a
# checkout with `origin`.
set -euo pipefail

tag="${1:?tag required}"
sha="${2:?sha required}"
title="${3:?title required}"
notes="${4:?notes required}"
dist="${5:?dist dir required}"

scripts="$(dirname -- "${BASH_SOURCE[0]}")"
bash "$scripts/assert-tag-absent.sh" "$tag"
bash "$scripts/assert-release-absent.sh" "$tag"

(cd "$dist" && sha256sum -c SHA256SUMS)
url="$(gh release create "$tag" "$dist"/* \
    --draft \
    --latest=false \
    --target "$sha" \
    --title "$title" \
    --notes "$notes")"
echo "Draft release created for commit $sha:"
echo "  $url"
