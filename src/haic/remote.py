"""Running the haic-* helper scripts on servers over OpenSSH."""

from __future__ import annotations

import asyncio
import os
import re
import shlex
from dataclasses import dataclass
from pathlib import Path

from .inventory import Server

HELPER_DIR = "/usr/local/sbin"
_HELPER_RE = re.compile(r"^haic-[a-z]+$")

MAX_OUTPUT = 200_000  # characters; longer output is truncated


class RemoteError(RuntimeError):
    pass


@dataclass(frozen=True)
class Result:
    rc: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.rc == 0


def control_dir() -> Path:
    base = os.environ.get("XDG_RUNTIME_DIR") or os.path.expanduser("~/.cache")
    path = Path(base) / "haic" / "ssh"
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    return path


def ssh_argv(server: Server, remote_argv: list[str], *, ctl: Path | None = None) -> list[str]:
    """Build the ssh command; arguments for the remote shell are quoted."""
    argv = [
        "ssh",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=10",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "ServerAliveInterval=15",
    ]
    if ctl is not None:
        argv += [
            "-o", "ControlMaster=auto",
            "-o", f"ControlPath={ctl}/%C",
            "-o", "ControlPersist=120",
        ]
    argv += ["-p", str(server.port), "-l", server.user, server.host, "--"]
    argv.append(shlex.join(remote_argv))
    return argv


def helper_argv(helper: str, args: list[str]) -> list[str]:
    if not _HELPER_RE.match(helper):
        raise RemoteError(f"invalid helper name {helper!r}")
    for a in args:
        if not isinstance(a, str) or "\x00" in a or "\n" in a:
            raise RemoteError(f"invalid argument {a!r}")
    return ["sudo", "-n", f"{HELPER_DIR}/{helper}", *args]


def _decode(data: bytes) -> str:
    text = data.decode("utf-8", errors="replace")
    if len(text) > MAX_OUTPUT:
        text = text[:MAX_OUTPUT] + f"\n... [truncated, {len(text)} chars total]"
    return text


async def run(
    server: Server, remote_argv: list[str], *, timeout: float = 60, input: bytes | None = None
) -> Result:
    argv = ssh_argv(server, remote_argv, ctl=control_dir())
    proc = await asyncio.create_subprocess_exec(
        *argv,
        stdin=asyncio.subprocess.DEVNULL if input is None else asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        out, err = await asyncio.wait_for(proc.communicate(input), timeout)
    except TimeoutError:
        proc.kill()
        await proc.wait()
        raise RemoteError(f"{server.name}: command timed out after {timeout}s") from None
    if proc.returncode == 255:
        raise RemoteError(f"{server.name}: ssh failed: {_decode(err).strip()}")
    return Result(rc=proc.returncode or 0, stdout=_decode(out), stderr=_decode(err))


async def helper(
    server: Server, name: str, *args: str, timeout: float = 60, input: bytes | None = None
) -> Result:
    """Run /usr/local/sbin/<name> via sudo on the server (optionally with stdin data)."""
    return await run(server, helper_argv(name, list(args)), timeout=timeout, input=input)


def parse_kv(text: str) -> dict:
    """Turn key=value output (with dot notation) into a nested dict."""
    result: dict = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if not sep:
            continue
        node = result
        *parents, leaf = key.split(".", 1)
        for p in parents:
            node = node.setdefault(p, {})
        node[leaf] = value
    return result
