# haic controller container (controller instance): Claude Code + haic MCP server.
#
# Built from the public repository (see examples/controller/compose.yaml):
#   context: https://github.com/jfkx/haic.git#main, dockerfile: docker/Dockerfile
#
# The code is read-only in the image (/opt/haic); update = new build. The
# instance configuration (/etc/haic) and the home directory (/home/haic:
# Claude Code login, instance SSH key) are volumes.
FROM debian:13-slim

ARG HAIC_UID=1000
ARG HAIC_GID=1000
ARG UV_VERSION=0.13.10

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates curl git openssh-client python3 less \
    && rm -rf /var/lib/apt/lists/*

# uv (pinned version) – only for installing dependencies during the build.
RUN curl -LsSf "https://astral.sh/uv/${UV_VERSION}/install.sh" \
        | env UV_INSTALL_DIR=/usr/local/bin UV_NO_MODIFY_PATH=1 sh

# Claude Code outside the home directory (which is a volume), without
# auto-updates – the version changes only with a new image build.
RUN mkdir -p /opt/claude \
    && curl -fsSL https://claude.ai/install.sh | HOME=/opt/claude bash \
    && chmod -R a+rX /opt/claude \
    && /opt/claude/.local/bin/claude --version

# haic code and its dependencies (without dev dependencies).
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
# Claude Code deny rules with the highest precedence (user or project
# settings cannot override them) – the file is owned by root.
COPY docker/managed-settings.json /etc/claude-code/managed-settings.json

ENV HAIC_CONFIG=/etc/haic \
    DISABLE_AUTOUPDATER=1 \
    PATH=/opt/haic/.venv/bin:$PATH

USER haic
# The Claude Code working directory is ~/controller in the volume (it stores
# e.g. the MCP server approval); the entrypoint creates it and `claude` (the
# wrapper) switches into it. WORKDIR is the home itself – a directory inside
# the volume would be created by Docker as root at start.
WORKDIR /home/haic
ENTRYPOINT ["/usr/local/bin/haic-entrypoint"]
CMD ["sleep", "infinity"]
