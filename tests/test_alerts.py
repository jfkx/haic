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
        "2026-12-04T01:58:12+01:00 web1 haic[1234]: haic-update installed "
        "8fe452cb03fa096013f36055751700acc0411c1e (by haic)\n"
        + "".join(f"2026-12-04T02:{i:02d}:00+01:00 web1 haic: haic-dns add x{i} (by haic)\n" for i in range(11))
    )
    env = {**os.environ, "HAIC_HEALTH_STATE_DIR": str(tmp_path), "HAIC_HEALTH_INPUT": str(f),
           "HAIC_HEALTH_ACTIONS": str(acts)}
    out = subprocess.run([str(H), "summary"], capture_output=True, text=True, env=env).stdout
    assert "haic changes in 24 h: 12" in out and "• … 2 earlier" in out
    assert "• 02:10 haic-dns add x10" in out and "(by " not in out and "Boot" not in out
    acts.write_text("2026-12-04T01:58:12+01:00 web1 haic: haic-update installed "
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


TG_TOKEN = "123456789:" + "A" * 35
DISCORD = "https://discord.com/api/webhooks/123456789012/" + "a" * 40


def tg_messages(out):
    return [json.loads(l) for l in out.split("=== telegram json\n")[1:] for l in [l.splitlines()[0]]]


def env_for(state, **extra):
    return {**os.environ, "HAIC_HEALTH_STATE_DIR": str(state), **{k: str(v) for k, v in extra.items()}}


def test_telegram_two_chats(tmp_path):
    assert h(tmp_path, "alerts-set", "telegram", TG_TOKEN).returncode == 0
    assert h(tmp_path, "alerts-set", "telegram-chat", "alerts", "-1001111111111").returncode == 0
    assert h(tmp_path, "alerts-set", "telegram-chat", "reports", "-1002222222222").returncode == 0
    status = h(tmp_path, "alerts-status").stdout
    assert "A" * 10 not in status and "telegram=bot 123456789 (token set)" in status
    assert "telegram.reports_chat=-1002222222222" in status
    # a new problem is an alert -> alerts chat, with sound
    out = run_with(tmp_path, [("warn", "disk", "86% <used> & more")])
    msgs = tg_messages(out)
    assert [m["chat_id"] for m in msgs] == ["-1001111111111"] and msgs[0]["disable_notification"] is False
    assert "86% &lt;used&gt; &amp; more" in msgs[0]["text"] and msgs[0]["text"].startswith("<b>haic ")
    # only resolved -> a report -> reports chat
    msgs = tg_messages(run_with(tmp_path, [("ok", "disk", "50%")]))
    assert [m["chat_id"] for m in msgs] == ["-1002222222222"] and "resolved" in msgs[0]["text"]
    # test message goes to both
    msgs = tg_messages(h(tmp_path, "alerts-test").stdout)
    assert [m["chat_id"] for m in msgs] == ["-1001111111111", "-1002222222222"]


def test_telegram_one_chat_reports_are_silent(tmp_path):
    h(tmp_path, "alerts-set", "telegram", TG_TOKEN)
    h(tmp_path, "alerts-set", "telegram-chat", "alerts", "@haicalerts")
    f = tmp_path / "input"
    f.write_text("ok\tdisk\t50% used\n")
    msgs = tg_messages(h(tmp_path, "summary", input_file=f).stdout)
    assert msgs[0]["chat_id"] == "@haicalerts" and msgs[0]["disable_notification"] is True
    assert "daily summary" in msgs[0]["text"]
    assert "reports go silently" in h(tmp_path, "alerts-status").stdout


def test_telegram_needs_alerts_chat(tmp_path):
    h(tmp_path, "alerts-set", "telegram", TG_TOKEN)
    out = run_with(tmp_path, [("crit", "x", "y")])
    assert "telegram json" not in out
    assert h(tmp_path, "alerts-summary", "on").returncode == 1        # no active channel yet


def test_routes(tmp_path):
    h(tmp_path, "alerts-set", "discord", DISCORD)
    h(tmp_path, "alerts-set", "ntfy", "https://ntfy.sh/haic-test-topic")
    assert "route=reports" in h(tmp_path, "alerts-route", "discord", "reports").stdout
    h(tmp_path, "alerts-route", "ntfy", "alerts")
    out = run_with(tmp_path, [("crit", "x", "y")])          # alert: ntfy only
    assert "=== ntfy" in out and "discord json" not in out
    out = run_with(tmp_path, [("ok", "x", "y")])            # resolved = report: discord, silent
    assert "=== ntfy" not in out
    assert json.loads(out.split("=== discord json\n")[1].splitlines()[0])["flags"] == 4096
    h(tmp_path, "alerts-route", "discord", "off")
    h(tmp_path, "alerts-route", "ntfy", "off")
    assert "route=off" in h(tmp_path, "alerts-status").stdout
    out = run_with(tmp_path, [("crit", "x", "y")])
    assert "===" not in out                                  # dormant, still configured
    assert "discord=https://discord.com/" in h(tmp_path, "alerts-status").stdout
    h(tmp_path, "alerts-route", "discord", "all")
    out = run_with(tmp_path, [("ok", "x", "y")])
    assert "discord json" in out


def test_report_priority_is_low_on_ntfy(tmp_path):
    h(tmp_path, "alerts-set", "ntfy", "https://ntfy.sh/haic-test-topic")
    run_with(tmp_path, [("crit", "x", "y")])
    out = run_with(tmp_path, [("ok", "x", "y")])
    assert "=== report:" in out and "[prio 2," in out


def test_info_message_actions_and_reboot(tmp_path):
    h(tmp_path, "alerts-set", "telegram", TG_TOKEN)
    h(tmp_path, "alerts-set", "telegram-chat", "alerts", "-1001111111111")
    h(tmp_path, "alerts-set", "telegram-chat", "reports", "-1002222222222")
    f = tmp_path / "input"
    f.write_text("ok\tdisk\t50% used\n")
    acts = tmp_path / "actions"
    acts.write_text("")

    def run(boot):
        return subprocess.run([str(H), "run"], capture_output=True, text=True,
                              env=env_for(tmp_path, HAIC_HEALTH_INPUT=f, HAIC_HEALTH_ACTIONS=acts,
                                          HAIC_HEALTH_BOOT_ID=boot)).stdout

    assert "telegram json" not in run("b1")                  # first run: only remembers state
    assert "telegram json" not in run("b1")                  # nothing happened
    acts.write_text("2026-12-13T20:33:28+01:00 web1 haic[1]: haic-service reload php8.4-fpm (by haic)\n")
    msgs = tg_messages(run("b2"))
    assert len(msgs) == 1 and msgs[0]["chat_id"] == "-1002222222222"
    assert "server rebooted" in msgs[0]["text"] and "• 20:33 haic-service reload php8.4-fpm" in msgs[0]["text"]
    assert "(by " not in msgs[0]["text"]


def test_alerts_chats(tmp_path):
    h(tmp_path, "alerts-set", "telegram", TG_TOKEN)
    upd = tmp_path / "updates.json"
    upd.write_text(json.dumps({"ok": True, "result": [
        {"update_id": 1, "my_chat_member": {"chat": {"id": -1001111111111, "type": "supergroup", "title": "haic alerts"}}},
        {"update_id": 2, "message": {"chat": {"id": -1001111111111, "type": "supergroup", "title": "haic alerts"}}},
        {"update_id": 3, "channel_post": {"chat": {"id": -1002222222222, "type": "channel", "title": "haic <reports>"}}},
        {"update_id": 4, "message": {"chat": {"id": 555555555, "type": "private", "first_name": "Jiří", "last_name": "Č"}}},
    ]}))
    res = subprocess.run([str(H), "alerts-chats"], capture_output=True, text=True,
                         env=env_for(tmp_path, HAIC_HEALTH_TG_UPDATES=upd))
    assert res.returncode == 0, res.stderr
    assert res.stdout.splitlines() == ["chat=-1001111111111\tsupergroup\thaic alerts",
                                       "chat=-1002222222222\tchannel\thaic reports",
                                       "chat=555555555\tprivate\tJiří Č"]
    upd.write_text('{"ok": true, "result": []}')
    res = subprocess.run([str(H), "alerts-chats"], capture_output=True, text=True,
                         env=env_for(tmp_path, HAIC_HEALTH_TG_UPDATES=upd))
    assert "chats=none" in res.stdout


def test_remove_telegram(tmp_path):
    h(tmp_path, "alerts-set", "telegram", TG_TOKEN)
    h(tmp_path, "alerts-set", "telegram-chat", "alerts", "-1001111111111")
    assert h(tmp_path, "alerts-set", "telegram-chat", "alerts", "-").returncode == 2
    assert "telegram=-" in h(tmp_path, "alerts-remove", "telegram").stdout
    assert "TELEGRAM" not in (tmp_path / "alerts.conf").read_text()


@pytest.mark.parametrize("args", [
    ("alerts-set", "telegram", "12345:short"),
    ("alerts-set", "telegram", "abc:" + "A" * 35),
    ("alerts-set", "telegram", TG_TOKEN, "x"),
    ("alerts-set", "telegram-chat", "alerts"),
    ("alerts-set", "telegram-chat", "main", "-1001111111111"),
    ("alerts-set", "telegram-chat", "alerts", "-100111; id"),
    ("alerts-set", "telegram-chat", "alerts", "@a"),
    ("alerts-route", "telegram", "off"),
    ("alerts-route", "discord", "loud"),
    ("alerts-route", "discord"),
    ("alerts-chats", "x"),
])
def test_rejects_telegram_and_routes(tmp_path, args):
    res = h(tmp_path, *args)
    assert res.returncode == 2, (args, res.stdout, res.stderr)


def test_mcp_alerts_set_telegram(monkeypatch, tmp_path):
    from haic import remote, server
    monkeypatch.setenv("HAIC_ENV_FILE", "/dev/null")
    monkeypatch.setenv("HAIC_AUDIT_LOG", str(tmp_path / "a.jsonl"))
    audit._logger = None
    calls = []

    async def helper(srv, name, *args, timeout=60, input=None):
        calls.append(args)
        return remote.Result(0, "ok", "")

    monkeypatch.setattr(server, "_helper", helper)
    asyncio.run(server.alerts_set(server="web1", channel="telegram", token=TG_TOKEN))
    assert calls == [("alerts-set", "telegram", TG_TOKEN)]
    assert TG_TOKEN not in (tmp_path / "a.jsonl").read_text()
    for bad in [dict(channel="telegram"), dict(channel="telegram", url="x", token=TG_TOKEN),
                dict(channel="discord"), dict(channel="slack", url="x")]:
        with pytest.raises(server.ToolError):
            asyncio.run(server.alerts_set(server="web1", **bad))
    asyncio.run(server.alerts_telegram_chat(server="web1", kind="reports", chat="-1002222222222"))
    asyncio.run(server.alerts_route(server="web1", channel="discord", route="off"))
    assert calls[-2:] == [("alerts-set", "telegram-chat", "reports", "-1002222222222"),
                          ("alerts-route", "discord", "off")]
    audit._logger = None
