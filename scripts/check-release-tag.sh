#!/bin/sh
# Guard the versioned release against a mistyped tag (#690):
# the tag must equal v<workspace version>, or the published
# binaries would print a --version label that disagrees with
# the bare package version carried in wire hello/welcome.
# Usage: check-release-tag.sh <tag> [Cargo.toml]
set -eu
tag=${1:?usage: check-release-tag.sh <tag> [Cargo.toml]}
manifest=${2:-Cargo.toml}
version=$(awk '
    /^\[workspace\.package\]/ { in_package = 1; next }
    /^\[/ { in_package = 0 }
    in_package && /^version = "/ {
        gsub(/"/, "", $3); print $3; exit
    }
' "$manifest")
if [ -z "$version" ]; then
    echo "::error::no workspace version found in $manifest" >&2
    exit 1
fi
if [ "$tag" != "v$version" ]; then
    echo "::error::release tag $tag does not equal v$version (workspace version in $manifest); refusing to publish" >&2
    exit 1
fi
echo "release tag $tag matches workspace version $version"
