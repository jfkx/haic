"""Podepsaný balík helperů z větve helpers-release (publikuje ho CI)."""

from __future__ import annotations

import asyncio
import io
import tarfile
from dataclasses import dataclass
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
BRANCH = "helpers-release"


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
        """Tar pro `haic-update install` (bundle.tar + bundle.tar.sig)."""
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


async def _git(*args: str) -> bytes:
    proc = await asyncio.create_subprocess_exec(
        "git", "-C", str(REPO), *args,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    out, err = await asyncio.wait_for(proc.communicate(), 60)
    if proc.returncode != 0:
        raise ReleaseError(f"git {' '.join(args)}: {err.decode(errors='replace').strip()}")
    return out


async def fetch() -> Release:
    """Stáhne aktuální stav větve helpers-release z originu."""
    await _git("fetch", "--quiet", "origin", f"+refs/heads/{BRANCH}:refs/remotes/origin/{BRANCH}")
    ref = f"refs/remotes/origin/{BRANCH}"
    manifest, bundle, sig = await asyncio.gather(
        _git("show", f"{ref}:MANIFEST"),
        _git("show", f"{ref}:bundle.tar"),
        _git("show", f"{ref}:bundle.tar.sig"),
    )
    return Release(
        manifest=parse_manifest(manifest.decode()),
        bundle=bundle,
        signature=sig,
    )
