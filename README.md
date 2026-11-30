# haic
Hosting AI Controler

Správa webhostingových serverů (nginx, PHP-FPM, bind9, MariaDB, certbot na
Debianu 13) pomocí Claude Code přes vlastní MCP server. Podrobnosti viz
[CLAUDE.md](CLAUDE.md).

```sh
cp examples/haic.env .env   # konfigurace instance (HAIC_CONFIG → inventory.yaml, notes.md)
uv sync            # závislosti
uv run pytest      # testy
uv run haic-mcp    # MCP server (stdio), registrovaný v .mcp.json
scripts/bootstrap-server.sh admin@server sudo       # bootstrap serveru (root)
```

## Provozní kontejner (ovládací instance)

Vzor nasazení je v [`examples/controller/`](examples/controller/): obraz se
staví přímo z tohoto repozitáře, konfigurace instance (`config/`) a domovský
adresář (`home/` – přihlášení Claude Code, SSH klíč) jsou volume.

```sh
cp -r examples/controller ~/haic-<instance> && cd ~/haic-<instance>
cp env.example .env && $EDITOR .env    # HAIC_INSTANCE, HAIC_UID, HAIC_GID
mkdir -p home config                    # + config/inventory.yaml, notes.md
docker compose up -d --build
docker compose logs haic                # veřejný SSH klíč instance → bootstrap
docker compose exec haic claude
```
