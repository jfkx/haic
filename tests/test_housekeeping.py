"""haic-housekeeping: which config copies are removed (test mode HAIC_HOUSEKEEPING_ROOT)."""

import os
import subprocess
from datetime import date, timedelta
from pathlib import Path

import pytest

HK = Path(__file__).resolve().parents[1] / "server" / "sbin" / "haic-housekeeping"


def run(root, *args):
    return subprocess.run([str(HK), *args], capture_output=True, text=True,
                          env={**os.environ, "HAIC_HOUSEKEEPING_ROOT": str(root)})


def stamp(days_ago, n=0):
    return (date.today() - timedelta(days=days_ago)).strftime("%Y%m%d") + f"-1200{n:02d}"


@pytest.fixture
def tree(tmp_path):
    web = tmp_path / "var/backups/haic/web"
    dns = tmp_path / "var/backups/haic/dns"
    guard = tmp_path / "var/backups/haic/guard"
    for d in (web, dns, guard, dns / "keys"):
        d.mkdir(parents=True)
    # 15 copies of one vhost: 3 recent, 12 old
    for i in range(3):
        (web / f"haic-a.cz.conf.{stamp(i)}").write_text("x")
    for i in range(12):
        (web / f"haic-a.cz.conf.{stamp(200 + i)}").write_text("x")
    # few copies of another file, all old – kept (fewer than 10)
    for i in range(4):
        (dns / f"named.conf.options.{stamp(300 + i)}").write_text("x")
    # never touched
    for i in range(12):
        (dns / f"a.cz.zone.{stamp(400 + i)}").write_text("zone data")
    (dns / f"keys-a.cz.{stamp(400)}.tar.gz").write_text("keys")
    (dns / "keys" / "Ka.cz.+013+12345.private").write_text("key")
    (web / f"a.cz-files-{stamp(400)}.tar.gz").write_text("site")
    (guard / f"haic.conf.{stamp(500)}").write_text("x")
    return tmp_path, web, dns, guard


def test_removes_only_old_copies_beyond_the_newest_ten(tree):
    root, web, dns, guard = tree
    res = run(root, "run")
    assert res.returncode == 0, res.stderr
    vhost = sorted(p.name for p in web.glob("haic-a.cz.conf.*"))
    assert len(vhost) == 10 and vhost[-1].endswith(stamp(0)[:8] + "-120000")     # newest 10 kept
    assert "removed 5 old config copies" in res.stdout
    assert len(list(dns.glob("named.conf.options.*"))) == 4                        # fewer than 10: all kept
    assert len(list(dns.glob("a.cz.zone.*"))) == 12                                # zone archives untouched
    assert (dns / f"keys-a.cz.{stamp(400)}.tar.gz").exists()
    assert (dns / "keys" / "Ka.cz.+013+12345.private").exists()
    assert (web / f"a.cz-files-{stamp(400)}.tar.gz").exists()
    assert (guard / f"haic.conf.{stamp(500)}").exists()
    assert "nothing to remove" in run(root, "run").stdout                           # idempotent


def test_dry_run_removes_nothing(tree):
    root, web, *_ = tree
    res = run(root, "run", "--dry-run")
    assert res.returncode == 0 and "would remove 5 old config copies" in res.stdout
    assert len(list(web.glob("haic-a.cz.conf.*"))) == 15


def test_recent_copies_are_never_removed(tmp_path):
    web = tmp_path / "var/backups/haic/web"
    web.mkdir(parents=True)
    for i in range(30):                                   # 30 copies, all from the last 30 days
        (web / f"x.conf.{stamp(i)}").write_text("x")
    assert "nothing to remove" in run(tmp_path, "run").stdout
    assert len(list(web.iterdir())) == 30


@pytest.mark.parametrize("args", [(), ("run", "--force"), ("run", "--dry-run", "x"), ("status", "x"),
                                  ("setup", "x"), ("purge",)])
def test_rejects(tmp_path, args):
    assert run(tmp_path, *args).returncode == 2
