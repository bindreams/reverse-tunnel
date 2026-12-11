#!/usr/bin/env bash
# Usage: create-draft-release.sh <tag-prefix> <revision> <sha> <title> <notes> <dist-dir>
# Creates a draft release `<tag-prefix>-<revision>` on commit <sha> holding <dist-dir>/SHA256SUMS and the files it lists,
# after checking that <revision> is a positive integer, that <sha> is on main, that neither the tag nor a release for it
# exists, and that <dist-dir> holds exactly those files with those sums. Needs GH_TOKEN and GH_REPO, and a checkout with
# `origin` and its full history.
set -euo pipefail
shopt -s inherit_errexit

prefix="${1:?tag prefix required}"
revision="${2:?revision required}"
sha="${3:?sha required}"
title="${4:?title required}"
notes="${5:?notes required}"
dist="${6:?dist dir required}"

if [[ ! "$revision" =~ ^[1-9][0-9]*$ ]]; then
    echo "::error::revision must be a positive integer, got '$revision'"
    exit 1
fi
tag="$prefix-$revision"

scripts="$(dirname -- "${BASH_SOURCE[0]}")"
# `workflow_dispatch` accepts --ref, so without this a draft can be built from unmerged code.
bash "$scripts/assert-on-main.sh" "$sha"
bash "$scripts/assert-tag-absent.sh" "$tag"
bash "$scripts/assert-release-absent.sh" "$tag"

(cd "$dist" && sha256sum -c SHA256SUMS)
listed="$(awk '{ sub(/^\*/, "", $2); print $2 }' "$dist/SHA256SUMS" | sort)"
present="$(cd "$dist" && ls -A | grep -vx SHA256SUMS | sort)"
if [[ "$listed" != "$present" ]]; then
    echo "::error::$dist holds files SHA256SUMS does not list, or lacks some it does:"
    diff <(echo "$listed") <(echo "$present") || true
    exit 1
fi

files=("$dist/SHA256SUMS")
while IFS= read -r file; do
    files+=("$dist/$file")
done <<<"$listed"

url="$(gh release create "$tag" "${files[@]}" \
    --draft \
    --latest=false \
    --target "$sha" \
    --title "$title" \
    --notes "$notes")"
echo "Draft release created for commit $sha:"
echo "  $url"
