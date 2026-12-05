#!/bin/bash
# Bootstrap of an existing server over SSH. Needs root – run by a human.
#
# Usage: scripts/bootstrap-server.sh [--harden] <ssh-target> [method] [public-keys]
#   --harden also: SSH key-only without root login and legacy MACs, postfix
#            local only (no port 25, websites cannot send mail) – make sure
#            your own login uses an SSH key
#   public-keys: file with the keys of the controller instances allowed to
#            log in as haic (replaces authorized_keys; default
#            ~/.ssh/id_ed25519.pub)
#   method:  sudo            (default) the target has passwordless sudo
#            root            log in directly as root
#            docker:<image>  the target has sudo only for docker; root comes
#                            from a container of a local image with chroot to /
#
#   e.g.: scripts/bootstrap-server.sh admin@web1.example.com sudo
set -euo pipefail

harden=()
if [ "${1:-}" = --harden ]; then harden=(--harden); shift; fi
[ $# -ge 1 ] && [ $# -le 3 ] || { echo "usage: $0 [--harden] <ssh-target> [sudo|root|docker:<image>] [pubkeys-file]" >&2; exit 2; }
target=$1
via=${2:-sudo}
pubkeys=${3:-$HOME/.ssh/id_ed25519.pub}
grep -qE '^(ssh-ed25519|ssh-rsa|ecdsa-sha2-[a-z0-9-]+) ' "$pubkeys" \
    || { echo "no public key in $pubkeys" >&2; exit 2; }
repo=$(cd "$(dirname "$0")/.." && pwd)

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
"$repo/scripts/bootstrap-bundle.sh" "${harden[@]}" "$tmp/bootstrap.tar" "$pubkeys"

# shellcheck disable=SC2016  # expanded on the server
remote_sh='d=$(mktemp -d) && tar -xf - -C "$d" && sh "$d/bootstrap.sh" "$d"; rc=$?; rm -rf "$d"; exit $rc'

case "$via" in
    sudo)   cmd="sudo -n /bin/sh -c $(printf '%q' "$remote_sh")" ;;
    root)   cmd="/bin/sh -c $(printf '%q' "$remote_sh")" ;;
    docker:?*)
        image=${via#docker:}
        cmd="sudo -n docker run --rm -i --network none --user 0 -v /:/host"
        cmd+=" --entrypoint chroot $(printf '%q' "$image") /host"
        cmd+=" /bin/sh -c $(printf '%q' "$remote_sh")"
        ;;
    *) echo "unknown method: $via" >&2; exit 2 ;;
esac

ssh -o BatchMode=yes "$target" "$cmd" < "$tmp/bootstrap.tar"
