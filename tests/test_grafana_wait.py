"""haic-monitor wait_grafana: a new Grafana answers only after its database
migrations, which can take longer than a minute on the first start."""

import subprocess
from pathlib import Path

import pytest

MON = Path(__file__).resolve().parents[1] / "server" / "sbin" / "haic-monitor"


def wait(tmp_path: Path, healthy_after: int, failed: bool = False, timeout: int = 180):
    body = subprocess.run(["sed", "-n", "/^wait_grafana() {/,/^}/p", str(MON)], capture_output=True, text=True).stdout
    assert body
    n = tmp_path / "n"
    n.write_text("0")
    script = f'''set -euo pipefail
GF_START_TIMEOUT={timeout}
fail() {{ echo "FAIL: $*"; exit 1; }}
curl() {{ local c; c=$(( $(cat {n}) + 1 )); echo $c > {n}; [ "$c" -gt {healthy_after} ]; }}
systemctl() {{ [ "$1" = is-failed ] && {"true" if failed else "false"}; }}
journalctl() {{ echo "migration step x"; }}
sleep() {{ :; }}
{body}
wait_grafana
echo ready'''
    res = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
    return res, int(n.read_text())


def test_ready_at_once(tmp_path):
    res, calls = wait(tmp_path, 0)
    assert res.returncode == 0 and res.stdout.strip() == "ready" and calls == 1


def test_first_start_longer_than_a_minute(tmp_path):
    # ~100 s of migrations (50 polls, 2 s apart): the old loop gave up after ~40 s
    res, calls = wait(tmp_path, 50)
    assert res.returncode == 0, res.stdout
    assert calls == 51


@pytest.mark.parametrize("failed, polls", [(False, 90), (True, 1)])
def test_gives_up_with_a_clear_error(tmp_path, failed, polls):
    res, calls = wait(tmp_path, 10_000, failed=failed)
    assert res.returncode == 1
    assert "Grafana does not answer on 127.0.0.1:3000 (waited up to 180 s): migration step x" in res.stdout
    assert calls == polls                     # a failed unit stops the wait early
