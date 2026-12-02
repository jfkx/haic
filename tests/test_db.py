"""Tests of haic-db: input validation and dry run (HAIC_DB_DRY_RUN=1)."""

import os
import subprocess
from pathlib import Path

import pytest

DB = Path(__file__).resolve().parents[1] / "server" / "sbin" / "haic-db"


def run(*args: str) -> subprocess.CompletedProcess:
    env = {**os.environ, "HAIC_DB_DRY_RUN": "1"}
    return subprocess.run([str(DB), *args], capture_output=True, text=True, env=env)


def test_add_dry_run():
    res = run("add", "Example.CZ", "Shop_db")
    assert res.returncode == 0, res.stderr
    out = res.stdout
    assert "CREATE DATABASE `shop_db` CHARACTER SET utf8mb4" in out
    assert "CREATE USER 'shop_db'@'localhost' IDENTIFIED BY '<generated>';" in out
    assert "GRANT ALL PRIVILEGES ON `shop_db`.* TO 'shop_db'@'localhost';" in out
    assert "/srv/www/example.cz/private/db-shop_db.env" in out
    assert "WITH GRANT OPTION" not in out


def test_credentials_file_is_plain_key_value():
    # PHP's parse_ini_file() rejects "#" comments (found on the POC server).
    out = run("add", "example.cz", "shop").stdout
    creds = out.split("-- credentials: /srv/www/example.cz/private/db-shop.env\n", 1)[1].splitlines()
    assert creds == ["DB_HOST=localhost", "DB_NAME=shop", "DB_USER=shop", "DB_PASSWORD=<generated>"]


@pytest.mark.parametrize(
    "args",
    [
        ("add", "example.cz"),
        ("add", "example.cz", "a"),                      # too short
        ("add", "example.cz", "1db"),                    # starts with a digit
        ("add", "example.cz", "db-name"),
        ("add", "example.cz", "db`; DROP DATABASE x; --"),
        ("add", "example.cz", "db'name"),
        ("add", "example.cz", "x" * 33),
        ("add", "example.cz", "mysql"),
        ("add", "example.cz", "information_schema"),
        ("add", "example.cz", "root"),
        ("add", "../etc", "shop"),
        ("add", "example", "shop"),
        ("del",),
        ("del", "a b"),
        ("password", "mysql"),
        ("check", "x;y"),
        ("backup", "../x"),
        ("backup-all", "0"),
        ("backup-all", "x"),
        ("backups", "a", "b"),
        ("setup", "x"),
        ("drop", "shop"),
        ("restore", "shop"),
        ("restore", "shop", "other-20261203-031500.sql.gz"),
        ("restore", "shop", "../shop-20261203-031500.sql.gz"),
        ("restore", "shop", "/etc/passwd"),
        ("restore", "shop", "shop-2026.sql.gz"),
        ("restore", "shop", "shop-20261203-031500.sql"),
        (),
    ],
)
def test_rejects(args):
    res = run(*args)
    assert res.returncode == 2, (args, res.stdout, res.stderr)
    assert res.stderr
