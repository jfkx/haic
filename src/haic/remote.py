"""Running the haic-* helper scripts on servers over OpenSSH."""

from __future__ import annotations

import asyncio
import hashlib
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


def known_hosts_file(server: Server, base: Path | None = None) -> Path | None:
    """known_hosts with the pinned host keys of a server (None if not pinned).
    Entries use the alias haic-<name>, independent of host name and port."""
    if not server.host_keys:
        return None
    base = base or control_dir().parent / "known_hosts"
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = base / server.name
    content = "".join(f"haic-{server.name} {k}\n" for k in server.host_keys)
    if not path.exists() or path.read_text() != content:
        path.write_text(content)
    return path


def ssh_argv(
    server: Server, remote_argv: list[str], *, ctl: Path | None = None, known_hosts: Path | None = None
) -> list[str]:
    """Build the ssh command; arguments for the remote shell are quoted. With
    known_hosts (pinned keys) an unknown or changed host key is refused."""
    argv = [
        "ssh",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=10",
        "-o", "ServerAliveInterval=15",
    ]
    if known_hosts is not None:
        argv += [
            "-o", "StrictHostKeyChecking=yes",
            "-o", f"UserKnownHostsFile={known_hosts}",
            "-o", "GlobalKnownHostsFile=/dev/null",
            "-o", f"HostKeyAlias=haic-{server.name}",
        ]
    else:
        argv += ["-o", "StrictHostKeyChecking=accept-new"]
    if ctl is not None:
        # The shared connection is keyed by target AND pinned keys: a reused
        # master connection skips host key verification, so a changed key
        # must never reuse a connection verified with the old one.
        ident = f"{server.user}@{server.host}:{server.port}|{server.name}|{'|'.join(server.host_keys)}"
        sock = hashlib.sha256(ident.encode()).hexdigest()[:24]
        argv += [
            "-o", "ControlMaster=auto",
            "-o", f"ControlPath={ctl}/{sock}",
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
    argv = ssh_argv(server, remote_argv, ctl=control_dir(), known_hosts=known_hosts_file(server))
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
        msg = _decode(err).strip()
        if "Host key verification failed" in msg or "REMOTE HOST IDENTIFICATION HAS CHANGED" in msg:
            msg += " – the server's host key does not match the pinned host_keys in the inventory"
        raise RemoteError(f"{server.name}: ssh failed: {msg}")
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
