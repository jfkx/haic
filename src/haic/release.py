"""Signed helper bundle from the helpers-release branch (published by CI).

The bundle is fetched from the public repository (HAIC_RELEASE_URL) into a
dedicated cache (bare repo in ~/.cache/haic/release.git), independent of
where the code runs – in the controller container the code is not a git
checkout. Authenticity comes from the signature, verified by haic-update on
the server, not from the download source.
"""

from __future__ import annotations

import asyncio
import io
import os
import tarfile
from dataclasses import dataclass
from pathlib import Path

from . import config

BRANCH = "helpers-release"
DEFAULT_URL = "https://github.com/jfkx/haic.git"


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


async def fetch(url: str | None = None, git_dir: Path | None = None) -> Release:
    """Fetch the current state of the helpers-release branch."""
    url = url or release_url()
    git_dir = git_dir or cache_dir()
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
