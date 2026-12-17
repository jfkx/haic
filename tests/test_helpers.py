"""Local input validation tests of the helper scripts server/sbin/haic-*.

Every tested input must be rejected before the script touches the system.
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
        ("haic-logs", "backup", "0"),
        ("haic-logs", "backup:x"),
        ("haic-logs", "journal:haic-backup"),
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
        ("haic-pkg", "auto-updates"),
        ("haic-pkg", "auto-updates", "yes"),
        ("haic-pkg", "auto-updates", "on", "25:00"),
        ("haic-pkg", "auto-updates", "on", "4:30"),
        ("haic-pkg", "auto-updates", "on", "04:30", "x"),
        ("haic-pkg", "auto-updates", "off", "04:30"),
        ("haic-pkg", "auto-updates", "on", "04:30;id"),
        ("haic-pkg", "auto-updates-status", "x"),
        ("haic-net",),
        ("haic-net", "flush"),
        ("haic-net", "listen", "x"),
        ("haic-firewall",),
        ("haic-firewall", "status", "x"),
        ("haic-firewall", "enable"),
        ("haic-firewall", "disable"),
        ("haic-firewall", "reset"),
        ("haic-firewall", "default", "allow"),
        ("haic-firewall", "allow", "ssh"),
        ("haic-firewall", "allow", "22"),
        ("haic-firewall", "allow", "22/tcp"),
        ("haic-firewall", "remove", "ssh"),
        ("haic-firewall", "allow", "http", "to", "1.2.3.4"),
        ("haic-firewall", "allow", "http", "from"),
        ("haic-firewall", "allow", "http", "from", "any; id"),
        ("haic-firewall", "allow", "http", "from", "example.com"),
        ("haic-firewall", "allow", "http", "from", "1.2.3.4/33"),
        ("haic-firewall", "allow", "http", "from", "1.2.3.4", "port", "22"),
        ("haic-firewall", "allow", "dns", "from", "-1"),
        ("haic-health",),
        ("haic-health", "fix"),
        ("haic-health", "check", "x"),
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
