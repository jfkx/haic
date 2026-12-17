"""backup_level in haic-health: snapshot age and failed runs of haic-backup."""

import subprocess
from pathlib import Path

import pytest

H = Path(__file__).resolve().parents[1] / "server" / "sbin" / "haic-health"
NOW = 1_800_000_000
HOUR = 3600


def level(tmp_path, state, running="no"):
    f = tmp_path / "state"
    f.write_text("".join(f"{k}={v}\n" for k, v in state.items()))
    fn = subprocess.run(["sed", "-n", "/^backup_level() {/,/^}/p", str(H)], capture_output=True, text=True).stdout
    assert fn
    res = subprocess.run(["bash", "-c", f"set -euo pipefail; {fn}\nbackup_level \"$1\" {NOW} \"$2\"", "x", str(f), running],
                         capture_output=True, text=True, env={"LC_ALL": "C", "PATH": "/usr/bin:/bin", "TZ": "UTC"})
    assert res.returncode == 0, res.stderr
    lvl, detail = res.stdout.rstrip("\n").split("\t")
    return lvl, detail


def test_fresh_success_is_ok(tmp_path):
    assert level(tmp_path, {"last_success": NOW - 5 * HOUR, "last_attempt": NOW - 5 * HOUR - 10,
                            "last_snapshot": "ecc6da47", "last_error": ""}) == ("ok", "last snapshot ecc6da47 5 h ago")


def test_failed_last_run_warns_right_away(tmp_path):
    lvl, detail = level(tmp_path, {
        "last_success": NOW - 24 * HOUR, "last_attempt": NOW - 2 * HOUR, "last_snapshot": "ecc6da47",
        "last_error": "restic exit 1: Load(<index/73462d94db>, 0, 0) failed: unexpected HTTP response (500)"})
    assert lvl == "warn"
    assert "last run failed" in detail and "500" in detail and "24 h ago" in detail


def test_running_backup_is_not_a_failure(tmp_path):
    assert level(tmp_path, {"last_success": NOW - 24 * HOUR, "last_attempt": NOW - 60,
                            "last_snapshot": "a", "last_error": ""}, running="yes")[0] == "ok"


def test_old_snapshot_stays_crit_when_run_failed(tmp_path):
    lvl, detail = level(tmp_path, {"last_success": NOW - 80 * HOUR, "last_attempt": NOW - HOUR,
                                   "last_snapshot": "a", "last_error": "x\ty"})
    assert lvl == "crit" and "x y" in detail


def test_incomplete_snapshot_warns(tmp_path):
    lvl, detail = level(tmp_path, {"last_success": NOW - HOUR, "last_attempt": NOW - HOUR - 900,
                                   "last_snapshot": "9008f812", "last_error": "some files could not be read"})
    assert lvl == "warn" and detail.endswith("– some files could not be read")


@pytest.mark.parametrize("state", [{}, {"last_error": "repository not reachable"}])
def test_no_success_yet(tmp_path, state):
    lvl, detail = level(tmp_path, state)
    assert lvl == "warn" and detail.startswith("no successful backup yet")
