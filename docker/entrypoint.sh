#!/bin/bash
# Start of the haic controller container: prepares the instance SSH key and
# checks the configuration, then runs the container command (default
# `sleep infinity`). Claude Code is used via `docker exec -it <container> claude`
# (working directory ~/controller).
set -euo pipefail

# The volumes must belong to the container user (HAIC_UID/HAIC_GID of the build).
owner_hint() {
    echo "haic: the container runs as $(id -u):$(id -g), $1 belongs to $(stat -c %u:%g "$1")." >&2
    echo "haic: set HAIC_UID/HAIC_GID in .env to the directory owner (or chown it)" >&2
    echo "haic: and rebuild the image: docker compose up -d --build" >&2
}
if [ ! -w "$HOME" ]; then
    echo "haic: ERROR – the home directory $HOME is not writable." >&2
    owner_hint "$HOME"
    exec sleep infinity   # do not restart in a loop (restart: unless-stopped)
fi
config_dir=${HAIC_CONFIG:-/etc/haic}
if [ -d "$config_dir" ] && [ ! -w "$config_dir" ]; then
    echo "haic: warning – $config_dir is read-only (notes cannot be updated)." >&2
    owner_hint "$config_dir"
fi

# Claude Code working directory: files from the image are refreshed on every
# start (updates come with a new image), local Claude Code settings stay.
workdir="$HOME/controller"
install -d -m 755 "$workdir"
cp -f /opt/haic/controller/CLAUDE.md /opt/haic/controller/.mcp.json "$workdir/"

key="$HOME/.ssh/id_ed25519"
if [ ! -f "$key" ]; then
    install -d -m 700 "$HOME/.ssh"
    ssh-keygen -q -t ed25519 -N '' -C "haic-${HAIC_INSTANCE:-default}@$(hostname)" -f "$key"
    echo "haic: generated the instance SSH key – add it to the servers (bootstrap):"
    cat "$key.pub"
fi

if [ ! -f "${HAIC_CONFIG:-/etc/haic}/inventory.yaml" ]; then
    echo "haic: WARNING – ${HAIC_CONFIG:-/etc/haic}/inventory.yaml is missing (template: /opt/haic/examples/config/)" >&2
fi

# Remote Control (HAIC_REMOTE_CONTROL=1): instead of idling, serve the
# controller to claude.ai/code and the Claude mobile app. Needs the Claude
# login in the home volume and a trusted ~/controller (run `claude` there once).
if [ "${HAIC_REMOTE_CONTROL:-0}" = 1 ] && [ "${1:-}" = sleep ]; then
    cd "$workdir"
    echo "haic: starting Remote Control as haic-${HAIC_INSTANCE:-default}"
    # Remote Control asks once "Enable Remote Control? (y/n)" and waits; the
    # answer is kept in ~/.claude.json (home volume). There is no flag for it.
    if ! grep -q '"remoteDialogSeen": *true' "$HOME/.claude.json" 2>/dev/null; then
        echo "haic: first start – answer the Remote Control question once:" \
             "docker attach haic-${HAIC_INSTANCE:-default}, press y + Enter, detach with Ctrl-P Ctrl-Q" >&2
    fi
    exec /opt/claude/.local/bin/claude remote-control --name "haic-${HAIC_INSTANCE:-default}"
fi

exec "$@"
