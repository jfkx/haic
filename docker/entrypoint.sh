#!/bin/bash
# Start provozního kontejneru haic: připraví SSH klíč instance a ověří
# konfiguraci. Pak spustí příkaz kontejneru (výchozí `sleep infinity`);
# s Claude Code se pracuje přes `docker exec -it <kontejner> claude`.
set -euo pipefail

key="$HOME/.ssh/id_ed25519"
if [ ! -f "$key" ]; then
    install -d -m 700 "$HOME/.ssh"
    ssh-keygen -q -t ed25519 -N '' -C "haic-${HAIC_INSTANCE:-default}@$(hostname)" -f "$key"
    echo "haic: vygenerován SSH klíč instance – přidej ho na servery (bootstrap):"
    cat "$key.pub"
fi

if [ ! -f "${HAIC_CONFIG:-/etc/haic}/inventory.yaml" ]; then
    echo "haic: POZOR – chybí ${HAIC_CONFIG:-/etc/haic}/inventory.yaml (vzor: /opt/haic/examples/config/)" >&2
fi

exec "$@"
