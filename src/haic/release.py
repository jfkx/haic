"""Signed helper bundle from the helpers-release branch (published by CI).

The bundle is fetched from the public repository (HAIC_RELEASE_URL) into a
dedicated cache (bare repo in ~/.cache/haic/release.git), independent of
where the code runs – in the controller container the code is not a git
checkout. Authenticity comes from the signature, verified by haic-update on
the server, not from the download source.
"""

from __future__ import annotations

import asyncio
import contextlib
import fcntl
import io
import os
import tarfile
from dataclasses import dataclass
from pathlib import Path

from . import config

BRANCH = "helpers-release"
DEFAULT_URL = "https://github.com/jfkx/haic.git"


# How long a fetch waits for another one using the same cache.
LOCK_TIMEOUT = 180


class ReleaseError(RuntimeError):
    pass


@dataclass(frozen=True)
class Release:
    manifest: dict[str, str]
    bundle: bytes
    signature: bytes

    @property
    def version(self) -> str:
        return self.manifest.get("version", "")

    def payload(self) -> bytes:
        """Tar for `haic-update install` (bundle.tar + bundle.tar.sig)."""
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
            for name, data in (("bundle.tar", self.bundle), ("bundle.tar.sig", self.signature)):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mode = 0o644
                tar.addfile(info, io.BytesIO(data))
        return buf.getvalue()


def parse_manifest(text: str) -> dict[str, str]:
    result = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            result[key.strip()] = value.strip()
    return result


def release_url(env: dict[str, str] | None = None) -> str:
    return config.environment(env).get("HAIC_RELEASE_URL") or DEFAULT_URL


def cache_dir() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache")
    return Path(base) / "haic" / "release.git"


async def _git(*args: str, git_dir: Path) -> bytes:
    proc = await asyncio.create_subprocess_exec(
        "git", f"--git-dir={git_dir}", *args,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
    )
    out, err = await asyncio.wait_for(proc.communicate(), 60)
    if proc.returncode != 0:
        raise ReleaseError(f"git {' '.join(args)}: {err.decode(errors='replace').strip()}")
    return out


@contextlib.asynccontextmanager
async def _cache_lock(git_dir: Path):
    """Exclusive lock on the cache: concurrent fetches (parallel tool calls,
    or several controller sessions) into one shallow repository fail with
    "shallow file has changed since we read it". Polls instead of blocking
    in a thread, so a cancelled call never leaves the lock held."""
    git_dir.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(git_dir.with_name(git_dir.name + ".lock"), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + LOCK_TIMEOUT
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if loop.time() >= deadline:
                    raise ReleaseError(f"release cache busy for {LOCK_TIMEOUT} s ({git_dir})") from None
                await asyncio.sleep(0.1)
        yield
    finally:
        os.close(fd)          # also releases the lock


async def fetch(url: str | None = None, git_dir: Path | None = None) -> Release:
    """Fetch the current state of the helpers-release branch."""
    url = url or release_url()
    git_dir = git_dir or cache_dir()
    async with _cache_lock(git_dir):
        if not (git_dir / "HEAD").exists():
            git_dir.mkdir(parents=True, exist_ok=True)
            await _git("init", "--quiet", "--bare", git_dir=git_dir)
        ref = f"refs/heads/{BRANCH}"
        await _git("fetch", "--quiet", "--depth=1", "--no-tags", url, f"+{ref}:{ref}", git_dir=git_dir)
        manifest, bundle, sig = await asyncio.gather(
            _git("show", f"{ref}:MANIFEST", git_dir=git_dir),
            _git("show", f"{ref}:bundle.tar", git_dir=git_dir),
            _git("show", f"{ref}:bundle.tar.sig", git_dir=git_dir),
        )
    return Release(
        manifest=parse_manifest(manifest.decode()),
        bundle=bundle,
        signature=sig,
    )
