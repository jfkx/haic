"""haic-dns secondary-status and its haic-health check: a secondary that does
not answer is reported, never hidden."""

import subprocess
from pathlib import Path

import pytest

SBIN = Path(__file__).resolve().parents[1] / "server" / "sbin"

# dig stub: the primary (127.0.0.1) has serial 5 everywhere; .1 is in sync,
# .2 is behind, .3 refuses (empty answer, exit 0), .4 does not answer (exit 9)
DIG = '''dig() {
    local a z
    for a in "$@"; do case $a in @*) s=${a#@} ;; esac; done
    z=${@: -2:1}
    echo "$s $z" >>"$CALLS"
    case $s in
        127.0.0.1|192.0.2.1) echo "ns. root. 5 1 1 1 1" ;;
        192.0.2.2) echo "ns. root. 4 1 1 1 1" ;;
        192.0.2.3) ;;
        *) return 9 ;;
    esac
}'''


def status(tmp_path: Path, secondaries: list[str]) -> tuple[subprocess.CompletedProcess, list[str]]:
    body = subprocess.run(["sed", "-n", "/^cmd_secondary_status() {/,/^}/p", str(SBIN / "haic-dns")],
                          capture_output=True, text=True).stdout
    assert body
    (tmp_path / "zones.d").mkdir(exist_ok=True)
    (tmp_path / "zones.d/a.cz.conf").write_text("")
    calls = tmp_path / "calls"
    calls.write_text("")
    script = f'''set -euo pipefail
CONFDIR={tmp_path}; CATALOG=catalog.haic; CALLS={calls}; dry_run=0
primary_only() {{ :; }}; require_tools() {{ :; }}; require_setup() {{ :; }}
secondary_list() {{ printf '%s\\n' {" ".join(secondaries)}; }}
{DIG}
{body}
cmd_secondary_status'''
    res = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
    return res, calls.read_text().splitlines()


def rows(out: str) -> list[tuple[str, str, str]]:
    return [(l.split()[0], l.split()[1], l.split()[-1]) for l in out.splitlines()[1:]]


def test_states(tmp_path):
    res, _ = status(tmp_path, ["192.0.2.1", "192.0.2.2", "192.0.2.3"])
    assert res.returncode == 0, res.stderr
    assert rows(res.stdout) == [
        ("192.0.2.1", "catalog.haic", "ok"), ("192.0.2.1", "a.cz", "ok"),
        ("192.0.2.2", "catalog.haic", "behind"), ("192.0.2.2", "a.cz", "behind"),
        ("192.0.2.3", "catalog.haic", "missing"), ("192.0.2.3", "a.cz", "missing"),
    ]


def test_unreachable_secondary_does_not_abort(tmp_path):
    res, calls = status(tmp_path, ["192.0.2.4", "192.0.2.1"])
    assert res.returncode == 0, res.stderr
    assert rows(res.stdout) == [
        ("192.0.2.4", "catalog.haic", "unreachable"), ("192.0.2.4", "a.cz", "unreachable"),
        ("192.0.2.1", "catalog.haic", "ok"), ("192.0.2.1", "a.cz", "ok"),
    ]
    # after the first timeout the remaining zones of that secondary are skipped
    assert [c for c in calls if c.startswith("192.0.2.4")] == ["192.0.2.4 catalog.haic"]


def health(tmp_path: Path, listing: str, rc: int) -> list[tuple[str, str, str]]:
    src = (SBIN / "haic-health").read_text()
    start = src.index("    if [ -s /etc/bind/haic/secondaries ]; then\n")
    block = src[start:src.index("\n    fi\n", start) + 7]
    stub = tmp_path / "status"
    stub.write_text(f"#!/bin/bash\ncat <<'X'\n{listing}X\nexit {rc}\n")
    stub.chmod(0o755)
    block = block.replace("[ -s /etc/bind/haic/secondaries ]", "true").replace("/usr/local/sbin/haic-dns secondary-status", str(stub))
    script = f'''set -euo pipefail
out() {{ printf '%s\\t%s\\t%s\\n' "$1" "$2" "$3"; }}
{block}'''
    res = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr
    return [tuple(l.split("\t")) for l in res.stdout.splitlines()]


HEADER = "secondary zone primary secondary state\n"

@pytest.mark.parametrize("listing, rc, expect", [
    (HEADER + "192.0.2.1 catalog.haic 5 5 ok\n192.0.2.1 a.cz 5 - unreachable\n", 0,
     [("ok", "secondary:192.0.2.1:catalog", "ok"), ("warn", "secondary:192.0.2.1:a.cz", "unreachable")]),
    # the listing died half way: what came is shown, plus a warning
    (HEADER, 9, [("warn", "secondaries", "secondary-status failed (exit 9)")]),
    ("", 1, [("warn", "secondaries", "secondary-status failed (exit 1)")]),
])
def test_health(tmp_path, listing, rc, expect):
    assert health(tmp_path, listing, rc) == expect
