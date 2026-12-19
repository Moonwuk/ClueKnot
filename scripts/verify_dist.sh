#!/usr/bin/env bash
# Build the committed tree twice in isolation, compare both distributions and
# write a manifest. No publication or tag creation. Requires Bash, git, uv and GNU coreutils.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
revision=$(git rev-parse --verify HEAD)
out=${1:-dist}
if [[ $(git rev-parse --is-shallow-repository) == true ]]; then
    echo "Fetch the full Git history before building versioned distributions." >&2
    exit 2
fi
distance=$(git rev-list --first-parent --count "$revision")
channel=()
if [[ $# -ge 2 ]]; then
    tagged_revision=$(git rev-parse --verify "refs/tags/$2^{commit}")
    [[ "$tagged_revision" == "$revision" ]]
    channel=(--release-tag "$2")
fi
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export SOURCE_DATE_EPOCH=1577836800
for build in first second; do
    root="$work/$build"
    mkdir -p "$root/src"
    git archive "$revision" | tar -xf - -C "$root/src"
    (
        cd "$root/src"
        python scripts/stamp_build.py --commit "$revision" --distance "$distance" "${channel[@]}"
        uv build --no-sources --build-constraints scripts/build-constraints.txt --out-dir ../dist
        cd ../dist
        sha256sum -- *.whl *.tar.gz > SHA256SUMS
    )
done
cmp "$work/first/dist/SHA256SUMS" "$work/second/dist/SHA256SUMS"
mkdir -p "$out"
cp "$work/first/dist/"{*.whl,*.tar.gz,SHA256SUMS} "$out/"
echo "Verified distributions for $revision"
(cd "$out" && sha256sum --check SHA256SUMS)
