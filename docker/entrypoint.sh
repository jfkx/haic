#!/bin/bash
# Start provozního kontejneru haic: připraví SSH klíč instance a ověří
# konfiguraci. Pak spustí příkaz kontejneru (výchozí `sleep infinity`);
# s Claude Code se pracuje přes `docker exec -it <kontejner> claude`
# (pracovní adresář ~/controller).
set -euo pipefail

# Volume musí patřit uživateli kontejneru (HAIC_UID/HAIC_GID z buildu).
owner_hint() {
    echo "haic: kontejner běží jako $(id -u):$(id -g), $1 patří $(stat -c %u:%g "$1")." >&2
    echo "haic: nastav HAIC_UID/HAIC_GID v .env na vlastníka adresáře (nebo ho chown)" >&2
    echo "haic: a obraz postav znovu: docker compose up -d --build" >&2
}
if [ ! -w "$HOME" ]; then
    echo "haic: CHYBA – do domovského adresáře $HOME nejde zapisovat." >&2
    owner_hint "$HOME"
    exec sleep infinity   # nespouštět se dokola (restart: unless-stopped)
fi
config_dir=${HAIC_CONFIG:-/etc/haic}
if [ -d "$config_dir" ] && [ ! -w "$config_dir" ]; then
    echo "haic: varování – $config_dir je jen pro čtení (poznámky nepůjde doplňovat)." >&2
    owner_hint "$config_dir"
fi

# Pracovní adresář Claude Code: soubory z obrazu se při každém startu
# obnoví (aktualizace s novým obrazem), lokální volby Claude Code zůstanou.
workdir="$HOME/controller"
install -d -m 755 "$workdir"
cp -f /opt/haic/controller/CLAUDE.md /opt/haic/controller/.mcp.json "$workdir/"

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
