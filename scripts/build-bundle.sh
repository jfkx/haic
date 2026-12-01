#!/bin/bash
# Builds the bundle of helper scripts server/sbin/haic-* for signing.
#
# Usage: scripts/build-bundle.sh <out-dir>
#
# Output: <dir>/bundle.tar (MANIFEST + sbin/haic-*) and <dir>/MANIFEST.
# Version = last commit touching server/sbin, timestamp = its time (rollback
# protection), so the same content gives the same version.
# Built only from a clean tree so that the signature matches the commit.
set -euo pipefail

[ $# -eq 1 ] || { echo "usage: $0 <out-dir>" >&2; exit 2; }
out=$1
repo=$(cd "$(dirname "$0")/.." && pwd)

if [ -n "$(git -C "$repo" status --porcelain -- server/sbin)" ]; then
    echo "build-bundle: server/sbin has uncommitted changes" >&2
    exit 1
fi
version=$(git -C "$repo" log -1 --format=%H -- server/sbin)
timestamp=$(git -C "$repo" log -1 --format=%ct -- server/sbin)
[ -n "$version" ] || { echo "build-bundle: no commit touches server/sbin" >&2; exit 1; }

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir "$stage/sbin"
cp "$repo"/server/sbin/haic-* "$stage/sbin/"
chmod 755 "$stage"/sbin/*
printf 'version=%s\ntimestamp=%s\n' "$version" "$timestamp" > "$stage/MANIFEST"

mkdir -p "$out"
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$timestamp" \
    -cf "$out/bundle.tar" -C "$stage" MANIFEST sbin
cp "$stage/MANIFEST" "$out/MANIFEST"
echo "built $out/bundle.tar (version $version)"
