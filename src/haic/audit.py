"""Audit log of the controller: every write operation as one JSON line.

This is the long-term "memory" of what was done – instance notes describe
only the current state. Lines are JSON so the log can later be shipped to a
log store (Loki, Elasticsearch, ...) unchanged. The file rotates by size.

    HAIC_AUDIT_LOG   path of the log (default ~/.local/state/haic/audit.jsonl)
"""

from __future__ import annotations

import functools
import inspect
import json
import logging
import logging.handlers
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable

MAX_BYTES = 5 * 1024 * 1024
# Arguments that may carry secrets (webhook URLs, tokens) are never logged.
SECRET_ARGS = {"url", "token", "webhook", "password", "secret"}
BACKUPS = 10
OUTPUT_EXCERPT = 2000

_logger: logging.Logger | None = None
_logger_path: Path | None = None


def log_path() -> Path:
    env = os.environ.get("HAIC_AUDIT_LOG")
    if env:
        return Path(env).expanduser()
    base = os.environ.get("XDG_STATE_HOME") or os.path.expanduser("~/.local/state")
    return Path(base) / "haic" / "audit.jsonl"


def _get_logger() -> logging.Logger:
    global _logger, _logger_path
    path = log_path()
    if _logger is None or _logger_path != path:
        path.parent.mkdir(parents=True, exist_ok=True)
        logger = logging.getLogger(f"haic.audit.{path}")
        logger.handlers.clear()
        logger.propagate = False
        logger.setLevel(logging.INFO)
        handler = logging.handlers.RotatingFileHandler(
            path, maxBytes=MAX_BYTES, backupCount=BACKUPS, encoding="utf-8"
        )
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)
        _logger, _logger_path = logger, path
    return _logger


def record(entry: dict[str, Any]) -> None:
    """Append one entry; a failure to write the log never breaks the tool."""
    try:
        _get_logger().info(json.dumps(entry, ensure_ascii=False, sort_keys=True))
    except Exception:  # noqa: BLE001 – auditing must not break operations
        pass


def read(limit: int = 50, server: str | None = None, tool: str | None = None) -> list[dict]:
    """Newest entries first, from the current and the rotated files."""
    path = log_path()
    files = [path] + [path.with_name(f"{path.name}.{i}") for i in range(1, BACKUPS + 1)]
    out: list[dict] = []
    for f in files:
        try:
            lines = f.read_text(encoding="utf-8").splitlines()
        except FileNotFoundError:
            continue
        for line in reversed(lines):
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                continue
            if server and e.get("args", {}).get("server") != server:
                continue
            if tool and e.get("tool") != tool:
                continue
            out.append(e)
            if len(out) >= limit:
                return out
    return out


def audited(instance: Callable[[], str]) -> Callable:
    """Decorator for async write tools: records tool, arguments, result and
    duration. instance() returns the controller instance name."""

    def deco(fn: Callable[..., Awaitable[Any]]) -> Callable[..., Awaitable[Any]]:
        sig = inspect.signature(fn)

        @functools.wraps(fn)
        async def wrapper(*args: Any, **kwargs: Any) -> Any:
            start = time.monotonic()
            try:
                call_args = dict(sig.bind_partial(*args, **kwargs).arguments)
            except TypeError:
                call_args = dict(kwargs)
            call_args = {k: ("<redacted>" if k in SECRET_ARGS and v else v) for k, v in call_args.items()}
            entry: dict[str, Any] = {
                "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "instance": instance(),
                "tool": fn.__name__,
                "args": call_args,
            }
            try:
                result = await fn(*args, **kwargs)
            except Exception as e:
                entry.update(ok=False, error=str(e)[:OUTPUT_EXCERPT])
                raise
            else:
                entry.update(ok=True, output=str(result)[:OUTPUT_EXCERPT])
                return result
            finally:
                entry["duration_ms"] = int((time.monotonic() - start) * 1000)
                record(entry)

        return wrapper

    return deco
