"""haic-backup: input validation and dry run (HAIC_BACKUP_DRY_RUN=1)."""

import os
import subprocess
from pathlib import Path

import pytest

B = Path(__file__).resolve().parents[1] / "server" / "sbin" / "haic-backup"


def run(*args, dry=True):
    env = {**os.environ, "HAIC_BACKUP_DRY_RUN": "1" if dry else "0"}
    return subprocess.run([str(B), *args], capture_output=True, text=True, env=env)


def test_setup_dry_run():
    res = run("setup", "https://backup.example.net/", "owl", "03:45")
    assert res.returncode == 0, res.stderr
    out = res.stdout
    assert "repository=rest:https://backup.example.net/owl/haic" in out
    assert "OnCalendar=*-*-* 03:45:00" in out and "ExecStart=/usr/local/sbin/haic-backup run" in out
    paths = out.split("--- backup\n", 1)[1].splitlines()
    for p in ("/srv/www", "/var/backups/haic", "/var/lib/bind/haic", "/etc/letsencrypt", "/var/lib/haic"):
        assert p in paths
    assert "--exclude=/srv/www/*/tmp" in paths and "--exclude=/etc/haic/backup.conf" in paths
    assert "/var/lib/mysql" not in paths


def test_default_user_and_prefix():
    out = run("setup", "https://backup.example.net:8443/restic", "-").stdout
    assert out.startswith("repository=rest:https://backup.example.net:8443/restic/")
    assert out.splitlines()[0].endswith("/haic")


@pytest.mark.parametrize(
    "args",
    [
        ("setup",),
        ("setup", "http://backup.example.net/"),
        ("setup", "https://user:pw@backup.example.net/"),
        ("setup", "https://backup.example.net/a b"),
        ("setup", "https://backup.example.net/;id"),
        ("setup", "https://backup.example.net/", "Owl"),
        ("setup", "https://backup.example.net/", "../x"),
        ("setup", "https://backup.example.net/", "owl", "25:00"),
        ("setup", "https://backup.example.net/", "owl", "03:45", "x"),
        ("run", "x"),
        ("status", "x"),
        ("snapshots", "x"),
        ("restore", "latest"),
        ("restore", "latest", "/etc/shadow"),
        ("restore", "latest", "/srv/www/../etc/shadow"),
        ("restore", "latest", "srv/www"),
        ("restore", "abc", "/srv/www"),
        ("restore", "latest;id", "/srv/www"),
        ("restore", "latest", "/srv/wwwx"),
        ("disable", "x"),
        ("exec", "id"),
        (),
    ],
)
def test_rejects(args):
    res = run(*args)
    assert res.returncode == 2, (args, res.stdout, res.stderr)
