# haic
Hosting AI Controller

Management of webhosting servers (nginx, PHP-FPM, bind9, MariaDB, certbot on
Debian 13) with Claude Code through a dedicated MCP server. See
[CLAUDE.md](CLAUDE.md) for details.

```sh
cp examples/haic.env .env   # instance config (HAIC_CONFIG → inventory.yaml, notes.md)
uv sync                     # dependencies
uv run pytest               # tests
uv run haic-mcp             # MCP server (stdio), registered in .mcp.json
scripts/bootstrap-server.sh --harden admin@server sudo   # server bootstrap (root)
```

## Controller container (controller instance)

The deployment template is in [`examples/controller/`](examples/controller/):
the image is built straight from this repository; the instance configuration
(`config/`) and the home directory (`home/` – Claude Code login, SSH key) are
volumes.

```sh
cp -r examples/controller ~/haic-<instance> && cd ~/haic-<instance>
cp env.example .env && $EDITOR .env    # HAIC_INSTANCE, HAIC_UID, HAIC_GID
mkdir -p home config                    # + config/inventory.yaml, notes.md
docker compose up -d --build
docker compose logs haic                # instance public SSH key → bootstrap
docker compose exec haic claude
```

Update: `docker compose build --pull && docker compose up -d && docker builder prune -f --filter until=168h`.
Every build leaves layers in Docker's build cache – without the prune (or a
weekly root cron entry with the same `docker builder prune` command) it grows
by gigabytes. Docker on the host is the host owner's, not haic's.

To chat with the controller from claude.ai/code or the Claude mobile app, set
`HAIC_REMOTE_CONTROL=1` in `.env` and `docker compose up -d`: the container
then runs Claude Code Remote Control (session `haic-<instance>`). On the first
start Remote Control asks once "Enable Remote Control? (y/n)" and waits (the
question is not visible in `docker compose logs`): `docker attach haic-<instance>`,
press `y` and Enter, detach with Ctrl-P Ctrl-Q (not Ctrl-C). The answer is kept
in `home/`, rebuilds do not ask again.
