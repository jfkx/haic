"""Alert change detection of haic-health (test mode: HAIC_HEALTH_STATE_DIR, non-root)."""

import asyncio
import json
import os
import subprocess
from pathlib import Path

import pytest

from haic import audit

H = Path(__file__).resolve().parents[1] / "server" / "sbin" / "haic-health"


def h(state, *args, input_file=None):
    env = {**os.environ, "HAIC_HEALTH_STATE_DIR": str(state)}
    if input_file:
        env["HAIC_HEALTH_INPUT"] = str(input_file)
    return subprocess.run([str(H), *args], capture_output=True, text=True, env=env)


def run_with(state, lines):
    f = state / "input"
    f.write_text("".join(f"{s}\t{n}\t{d}\n" for s, n, d in lines))
    res = h(state, "run", input_file=f)
    assert res.returncode == 0, res.stderr
    return res.stdout


def test_notifies_only_changes(tmp_path):
    assert h(tmp_path, "alerts-set", "ntfy", "https://ntfy.sh/haic-test-topic").returncode == 0
    assert oct((tmp_path / "alerts.conf").stat().st_mode)[-3:] == "600"
    out = run_with(tmp_path, [("ok", "disk", "50%"), ("warn", "cert:a", "15 days"), ("crit", "service:nginx", "failed")])
    assert "1 crit, 1 warn" in out and "🟠 cert:a" in out and "🔴 service:nginx" in out
    out = run_with(tmp_path, [("warn", "cert:a", "15 days"), ("crit", "service:nginx", "failed")])
    assert "===" not in out                                   # nothing changed
    out = run_with(tmp_path, [("crit", "cert:a", "5 days"), ("ok", "service:nginx", "active")])
    assert "🔴 cert:a – 5 days" in out and "✅ service:nginx resolved" in out
    out = run_with(tmp_path, [("ok", "cert:a", "89 days")])
    assert "all ok" in out and "✅ cert:a resolved" in out


def test_no_channel_no_message(tmp_path):
    out = run_with(tmp_path, [("crit", "service:nginx", "failed")])
    assert "===" not in out and "problems: 1" in out


def test_discord_payload_is_json(tmp_path):
    h(tmp_path, "alerts-set", "discord", "https://discord.com/api/webhooks/123456789012/" + "a" * 40)
    out = run_with(tmp_path, [("crit", "x", 'quote " and \\ backslash')])
    payload = out.split("=== discord json\n", 1)[1].splitlines()[0]
    data = json.loads(payload)
    assert data["username"] == "haic" and 'quote " and \\ backslash' in data["content"]


def test_daily_summary(tmp_path):
    h(tmp_path, "alerts-set", "discord", "https://discord.com/api/webhooks/123456789012/" + "a" * 40)
    res = h(tmp_path, "alerts-summary", "on", "06:45")
    assert res.returncode == 0 and "daily_summary=06:45" in res.stdout
    f = tmp_path / "input"
    f.write_text(
        "ok\tdisk\t50% used\n"
        "ok\tcert:a.cz\texpires in 80 days (2027-02-20)\n"
        "ok\tcert:b.cz\texpires in 30 days (2027-01-01)\n"
        "ok\tsite:a.cz\tHTTPS 200\n"
        "ok\tbackup:blog\tnewest dump 5 h old\n"
        "warn\tbackup:shop\tnewest dump 40 h old\n"
    )
    out = h(tmp_path, "summary", input_file=f).stdout
    assert "daily summary – 1 warn" in out and "Checks: 5 ok, 1 warn, 0 crit" in out
    assert "🟠 backup:shop – newest dump 40 h old" in out
    # domains are only counted, problems are listed at the top
    assert "Certificates: 2 – all valid, nearest expiry in 30 days (b.cz)" in out
    assert "Sites: 1 – all ok" in out and "Database dumps: 2 – 1 with problems (see above)" in out
    assert "DNS zones" not in out and "a.cz: " not in out
    data = json.loads(out.split("=== discord json\n", 1)[1].splitlines()[0])
    assert data["content"].startswith("**haic ")
    assert "daily_summary=off" in h(tmp_path, "alerts-summary", "off").stdout


def test_summary_actions(tmp_path):
    h(tmp_path, "alerts-set", "ntfy", "https://ntfy.sh/haic-test-topic")
    f = tmp_path / "input"
    f.write_text("ok\tdisk\t50% used\n")
    acts = tmp_path / "actions"
    acts.write_text(
        "-- Boot 0123 --\n"
        "2026-12-04T01:58:12+01:00 owl haic[1234]: haic-update installed "
        "8fe452cb03fa096013f36055751700acc0411c1e (by haic)\n"
        + "".join(f"2026-12-04T02:{i:02d}:00+01:00 owl haic: haic-dns add x{i} (by haic)\n" for i in range(11))
    )
    env = {**os.environ, "HAIC_HEALTH_STATE_DIR": str(tmp_path), "HAIC_HEALTH_INPUT": str(f),
           "HAIC_HEALTH_ACTIONS": str(acts)}
    out = subprocess.run([str(H), "summary"], capture_output=True, text=True, env=env).stdout
    assert "haic changes in 24 h: 12" in out and "• … 2 earlier" in out
    assert "• 02:10 haic-dns add x10" in out and "(by " not in out and "Boot" not in out
    acts.write_text("2026-12-04T01:58:12+01:00 owl haic: haic-update installed "
                    "8fe452cb03fa096013f36055751700acc0411c1e (by haic)\n")
    out = subprocess.run([str(H), "summary"], capture_output=True, text=True, env=env).stdout
    assert "• 01:58 haic-update installed 8fe452c\n" in out
    acts.write_text("")
    out = subprocess.run([str(H), "summary"], capture_output=True, text=True, env=env).stdout
    assert "haic changes in 24 h: none" in out


def test_summary_needs_channel(tmp_path):
    assert h(tmp_path, "alerts-summary", "on").returncode == 1


def test_status_is_masked(tmp_path):
    h(tmp_path, "alerts-set", "ntfy", "https://ntfy.sh/very-secret-topic-name", "tk_abcdefghijklmnop")
    out = h(tmp_path, "alerts-status").stdout
    assert "very-secret" not in out and "tk_" not in out and "(token set)" in out


@pytest.mark.parametrize("args", [
    ("alerts-set", "ntfy", "http://ntfy.sh/topic"),
    ("alerts-set", "ntfy", "https://ntfy.sh/topic;id"),
    ("alerts-set", "ntfy", "https://ntfy.sh/a/b"),
    ("alerts-set", "ntfy", "https://ntfy.sh/topic", "token"),
    ("alerts-set", "discord", "https://evil.example/api/webhooks/1/x"),
    ("alerts-set", "discord", "https://discord.com/api/webhooks/123456789012/short"),
    ("alerts-set", "slack", "https://hooks.slack.com/x"),
    ("alerts-remove", "email"),
    ("alerts-test", "x"),
    ("alerts-summary",),
    ("alerts-summary", "on", "25:00"),
    ("alerts-summary", "on", "7:30"),
    ("alerts-summary", "on", "07:30", "x"),
    ("alerts-summary", "daily"),
    ("summary", "x"),
    ("run", "x"),
    ("check", "x"),
    (),
])
def test_rejects(tmp_path, args):
    res = h(tmp_path, *args)
    assert res.returncode == 2, (args, res.stdout, res.stderr)


def test_audit_redacts_secret_args(tmp_path, monkeypatch):
    monkeypatch.setenv("HAIC_AUDIT_LOG", str(tmp_path / "a.jsonl"))
    audit._logger = None

    @audit.audited(lambda: "t")
    async def alerts_set(server: str, channel: str, url: str, token: str | None = None) -> str:
        return "ok"

    asyncio.run(alerts_set("web1", "ntfy", "https://ntfy.sh/secret-topic", token="tk_secret"))
    entry = json.loads((tmp_path / "a.jsonl").read_text())
    assert entry["args"] == {"server": "web1", "channel": "ntfy", "url": "<redacted>", "token": "<redacted>"}
    audit._logger = None


def test_run_writes_metrics(tmp_path):
    tf = tmp_path / "textfile"
    tf.mkdir()
    f = tmp_path / "input"
    f.write_text('ok\tdisk\t50% used\nwarn\tcert:a.cz\t15 days\ncrit\tservice:nginx\tfailed\nok\tweird"name\\x\tok\n')
    env = {**os.environ, "HAIC_HEALTH_STATE_DIR": str(tmp_path), "HAIC_HEALTH_INPUT": str(f), "HAIC_HEALTH_TEXTFILE": str(tf)}
    res = subprocess.run([str(H), "run"], capture_output=True, text=True, env=env)
    assert res.returncode == 0, res.stderr
    m = (tf / "haic_health.prom").read_text()
    assert 'haic_health_status{check="disk"} 0' in m
    assert 'haic_health_status{check="cert:a.cz"} 1' in m
    assert 'haic_health_status{check="service:nginx"} 2' in m
    assert 'haic_health_status{check="weird\\"name\\\\x"} 0' in m
    assert "haic_health_last_run_timestamp_seconds " in m
    assert not list(tf.glob(".haic_health.*"))                  # written atomically
