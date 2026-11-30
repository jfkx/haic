"""Lokální testy validace vstupů pomocných skriptů server/sbin/haic-*.

Všechny testované vstupy musí skript odmítnout dřív, než se dotkne systému.
"""

import subprocess
from pathlib import Path

import pytest

SBIN = Path(__file__).resolve().parents[1] / "server" / "sbin"
HELPERS = sorted(SBIN.glob("haic-*"))


def run(*argv: str) -> subprocess.CompletedProcess:
    return subprocess.run([str(SBIN / argv[0]), *argv[1:]], capture_output=True, text=True)


@pytest.mark.parametrize("path", HELPERS, ids=lambda p: p.name)
def test_syntax(path):
    subprocess.run(["bash", "-n", str(path)], check=True)


@pytest.mark.parametrize(
    "argv",
    [
        ("haic-info", "x"),
        ("haic-service",),
        ("haic-service", "status", "sshd"),
        ("haic-service", "stop", "nginx"),
        ("haic-service", "reload", "php8.4-fpm; id"),
        ("haic-service", "reload", "../nginx"),
        ("haic-logs", "journal:ssh"),
        ("haic-logs", "journal:nginx", "0"),
        ("haic-logs", "journal:nginx", "5000"),
        ("haic-logs", "journal:nginx", "-n1"),
        ("haic-logs", "nginx:../../etc/shadow"),
        ("haic-logs", "nginx:error"),
        ("haic-logs", "php-fpm:8"),
        ("haic-logs", "/var/log/syslog"),
        ("haic-read", "cat", "/etc/shadow"),
        ("haic-read", "cat", "/etc/passwd"),
        ("haic-read", "ls", "/root"),
        ("haic-read", "rm", "/etc/nginx"),
        ("haic-pkg", "install", "openssh-server"),
        ("haic-pkg", "install", "-oAPT::Update::Pre-Invoke::=id"),
        ("haic-pkg", "install", "nginx", "sudo"),
        ("haic-pkg", "remove", "nginx"),
        ("haic-pkg", "status", "x"),
        ("haic-net",),
        ("haic-net", "flush"),
        ("haic-net", "listen", "x"),
        ("haic-update",),
        ("haic-update", "remove"),
        ("haic-update", "install", "x"),
    ],
)
def test_rejects(argv):
    res = run(*argv)
    assert res.returncode == 2, (argv, res.stdout, res.stderr)
    assert res.stderr


def test_info_runs_locally():
    res = run("haic-info")
    assert res.returncode == 0, res.stderr
    assert "hostname=" in res.stdout
    assert "svc.nginx=" in res.stdout
