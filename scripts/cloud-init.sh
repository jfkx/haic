#!/bin/bash
# Vygeneruje cloud-init user-data, které při prvním startu nového serveru
# spustí server/bootstrap.sh (uživatel haic, sudoers, podepsané helpery).
#
# Použití: scripts/cloud-init.sh [veřejný-klíč] > user-data.yaml
#
# Obsahuje jen veřejné údaje (klíče a podepsaný balík), žádná tajemství.
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
"$repo/scripts/bootstrap-bundle.sh" "$tmp/bootstrap.tar" "$@"

cat <<EOF
#cloud-config
# haic bootstrap – vygenerováno scripts/cloud-init.sh
write_files:
  - path: /root/haic-bootstrap.tar
    owner: root:root
    permissions: "0600"
    encoding: b64
    content: $(base64 -w0 "$tmp/bootstrap.tar")
runcmd:
  - [sh, -c, 'd=\$(mktemp -d) && tar -xf /root/haic-bootstrap.tar -C "\$d" && sh "\$d/bootstrap.sh" "\$d"; rc=\$?; rm -rf "\$d" /root/haic-bootstrap.tar; exit \$rc']
EOF
