#!/bin/sh
# claude v provozním kontejneru: spuštěno z domovského adresáře (výchozí
# adresář `docker exec`) se přepne do ~/controller – tam je CLAUDE.md,
# .mcp.json a lokální volby Claude Code. Jinak se chová jako claude.
if [ -d "$HOME/controller" ] && [ "$(pwd -P)" = "$(cd "$HOME" && pwd -P)" ]; then
    cd "$HOME/controller" || exit 1
fi
exec /opt/claude/.local/bin/claude "$@"
