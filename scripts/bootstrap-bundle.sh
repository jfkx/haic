#!/bin/bash
# Sestaví tar pro server/bootstrap.sh: bootstrap.sh, authorized_keys,
# allowed_signers a podepsaný balík helperů z větve helpers-release.
#
# Použití: scripts/bootstrap-bundle.sh <výstup.tar> [veřejný-klíč]
#   veřejný klíč = klíč, kterým se kontejner přihlašuje jako haic
#   (výchozí ~/.ssh/id_ed25519.pub)
set -euo pipefail

[ $# -ge 1 ] && [ $# -le 2 ] || { echo "usage: $0 <out.tar> [pubkey]" >&2; exit 2; }
out=$1
pubkey=${2:-$HOME/.ssh/id_ed25519.pub}
repo=$(cd "$(dirname "$0")/.." && pwd)

grep -qvE '^\s*(#|$)' "$repo/server/allowed_signers" \
    || { echo "bootstrap-bundle: server/allowed_signers has no key" >&2; exit 1; }

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
git -C "$repo" fetch -q origin helpers-release
git -C "$repo" show origin/helpers-release:bundle.tar > "$stage/bundle.tar"
git -C "$repo" show origin/helpers-release:bundle.tar.sig > "$stage/bundle.tar.sig"
ssh-keygen -Y verify -f "$repo/server/allowed_signers" -I haic-release -n haic-helpers \
    -s "$stage/bundle.tar.sig" < "$stage/bundle.tar" >/dev/null
cp "$repo/server/bootstrap.sh" "$repo/server/allowed_signers" "$stage/"
cp "$pubkey" "$stage/authorized_keys"

tar -C "$stage" -cf "$out" --owner=0 --group=0 \
    bootstrap.sh authorized_keys allowed_signers bundle.tar bundle.tar.sig
echo "built $out ($(git -C "$repo" show origin/helpers-release:MANIFEST | tr '\n' ' '))" >&2
