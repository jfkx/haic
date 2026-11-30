"""Configuration of a haic controller instance.

The repository holds only generic code. Everything that belongs to a
specific instance (servers, notes, access) lives outside git in HAIC_CONFIG:

    $HAIC_CONFIG/inventory.yaml   servers and roles (required)
    $HAIC_CONFIG/notes.md         instance-specific notes for Claude (optional)

Environment variables (passed by Docker via --env-file, or read from the
file HAIC_ENV_FILE, default <repo>/.env):

    HAIC_INSTANCE   instance name (default "default")
    HAIC_CONFIG     directory with the instance configuration (required)

Variables from the environment take precedence over the file.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]

_KEY_RE = re.compile(r"^[A-Z_][A-Z0-9_]*$")
_INSTANCE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


class ConfigError(ValueError):
    pass


def parse_env_file(text: str) -> dict[str, str]:
    """Simple KEY=VALUE format (compatible with docker --env-file); empty
    lines and # comments are ignored, values may be quoted."""
    result: dict[str, str] = {}
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].lstrip()
        key, sep, value = line.partition("=")
        key = key.strip()
        if not sep or not _KEY_RE.match(key):
            raise ConfigError(f"env file line {n}: expected KEY=VALUE")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        result[key] = value
    return result


@dataclass(frozen=True)
class Settings:
    instance: str
    config_dir: Path

    @property
    def inventory_path(self) -> Path:
        return self.config_dir / "inventory.yaml"

    @property
    def notes_path(self) -> Path:
        return self.config_dir / "notes.md"

    def notes(self) -> str:
        try:
            return self.notes_path.read_text(encoding="utf-8").strip()
        except FileNotFoundError:
            return ""


def environment(env: dict[str, str] | None = None) -> dict[str, str]:
    """Environment variables completed with values from the env file."""
    env = dict(os.environ if env is None else env)
    explicit = env.get("HAIC_ENV_FILE")
    path = Path(explicit) if explicit else REPO / ".env"
    if path.exists() and not path.is_dir():
        for key, value in parse_env_file(path.read_text(encoding="utf-8")).items():
            env.setdefault(key, value)
    elif explicit:
        raise ConfigError(f"HAIC_ENV_FILE {path} does not exist")
    return env


def load(env: dict[str, str] | None = None) -> Settings:
    env = environment(env)
    instance = env.get("HAIC_INSTANCE", "default")
    if not _INSTANCE_RE.match(instance):
        raise ConfigError(f"invalid HAIC_INSTANCE {instance!r}")
    config = env.get("HAIC_CONFIG")
    if not config:
        raise ConfigError(
            "HAIC_CONFIG is not set (set it in the environment or in "
            f"{REPO / '.env'}; see examples/haic.env)"
        )
    config_dir = Path(config).expanduser()
    if not config_dir.is_dir():
        raise ConfigError(f"HAIC_CONFIG {config_dir} is not a directory")
    return Settings(instance=instance, config_dir=config_dir)
