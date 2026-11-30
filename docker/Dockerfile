# Provozní kontejner haic (ovládací instance): Claude Code + MCP server haic.
#
# Build z veřejného repozitáře (viz examples/controller/compose.yaml):
#   context: https://github.com/jfkx/haic.git#main, dockerfile: docker/Dockerfile
#
# Kód je v obrazu jen pro čtení (/opt/haic), aktualizace = nový build.
# Konfigurace instance (/etc/haic) a domovský adresář (/home/haic: přihlášení
# Claude Code, SSH klíč instance) jsou volume.
FROM debian:13-slim

ARG HAIC_UID=1000
ARG HAIC_GID=1000
ARG UV_VERSION=0.13.10

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates curl git openssh-client python3 less \
    && rm -rf /var/lib/apt/lists/*

# uv (pevná verze) – jen pro instalaci závislostí při buildu.
RUN curl -LsSf "https://astral.sh/uv/${UV_VERSION}/install.sh" \
        | env UV_INSTALL_DIR=/usr/local/bin UV_NO_MODIFY_PATH=1 sh

# Claude Code mimo domovský adresář (ten je volume), bez automatických
# aktualizací – verze se mění jen novým buildem obrazu.
RUN mkdir -p /opt/claude \
    && curl -fsSL https://claude.ai/install.sh | HOME=/opt/claude bash \
    && chmod -R a+rX /opt/claude \
    && /opt/claude/.local/bin/claude --version

# Kód haic a jeho závislosti (bez dev závislostí).
COPY . /opt/haic
WORKDIR /opt/haic
RUN UV_PYTHON_DOWNLOADS=never UV_LINK_MODE=copy \
        uv sync --frozen --no-dev --compile-bytecode \
    && chmod -R a+rX /opt/haic \
    && /opt/haic/.venv/bin/python -c "import haic.server"

RUN groupadd -g "${HAIC_GID}" haic \
    && useradd -m -u "${HAIC_UID}" -g "${HAIC_GID}" -s /bin/bash haic \
    && install -d -o haic -g haic -m 755 /etc/haic /home/haic/controller

COPY docker/entrypoint.sh /usr/local/bin/haic-entrypoint
COPY docker/claude-wrapper.sh /usr/local/bin/claude
# Zákazy pro Claude Code s nejvyšší prioritou (nejdou přebít uživatelským ani
# projektovým nastavením) – soubor patří rootovi.
COPY docker/managed-settings.json /etc/claude-code/managed-settings.json

ENV HAIC_CONFIG=/etc/haic \
    DISABLE_AUTOUPDATER=1 \
    PATH=/opt/haic/.venv/bin:$PATH

USER haic
# Pracovní adresář Claude Code je ~/controller ve volume (ukládá se tam např.
# schválení MCP serveru); vytváří ho entrypoint a `claude` (obal) se do něj
# přepne. WORKDIR je samotný domov – adresář uvnitř volume by Docker při
# startu vytvořil jako root.
WORKDIR /home/haic
ENTRYPOINT ["/usr/local/bin/haic-entrypoint"]
CMD ["sleep", "infinity"]
