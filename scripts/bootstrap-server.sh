#!/bin/bash
# Bootstrap existujícího serveru přes SSH. Vyžaduje root – spouští člověk.
#
# Použití: scripts/bootstrap-server.sh <ssh-cíl> [způsob] [veřejné-klíče]
#   veřejné-klíče: soubor s klíči ovládacích instancí, které se smí
#            přihlásit jako haic (nahradí authorized_keys; výchozí
#            ~/.ssh/id_ed25519.pub)
#   způsob:  sudo            (výchozí) cíl má sudo bez hesla
#            root            přihlášení přímo jako root
#            docker:<image>  cíl má sudo jen na docker; root se získá přes
#                            kontejner z lokálního image s chroot do / hostu
#
#   např.: scripts/bootstrap-server.sh admin@web1.example.com sudo
set -euo pipefail

[ $# -ge 1 ] && [ $# -le 3 ] || { echo "usage: $0 <ssh-target> [sudo|root|docker:<image>] [pubkeys-file]" >&2; exit 2; }
target=$1
via=${2:-sudo}
pubkeys=${3:-$HOME/.ssh/id_ed25519.pub}
grep -qE '^(ssh-ed25519|ssh-rsa|ecdsa-sha2-[a-z0-9-]+) ' "$pubkeys" \
    || { echo "no public key in $pubkeys" >&2; exit 2; }
repo=$(cd "$(dirname "$0")/.." && pwd)

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
"$repo/scripts/bootstrap-bundle.sh" "$tmp/bootstrap.tar" "$pubkeys"

# shellcheck disable=SC2016  # rozbalí se až na serveru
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
