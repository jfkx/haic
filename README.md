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
