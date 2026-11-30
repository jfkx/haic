#!/bin/sh
# claude in the controller container: when started from the home directory
# (the default directory of `docker exec`) it switches to ~/controller, where
# CLAUDE.md, .mcp.json and the local Claude Code settings live. Otherwise it
# behaves like claude.
if [ -d "$HOME/controller" ] && [ "$(pwd -P)" = "$(cd "$HOME" && pwd -P)" ]; then
    cd "$HOME/controller" || exit 1
fi
exec /opt/claude/.local/bin/claude "$@"
