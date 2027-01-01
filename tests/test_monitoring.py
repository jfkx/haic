"""Monitoring roles: haic-monitor (collector), haic-agent, the metrics firewall
service and the MCP link flow."""

import asyncio
import json
import os
import subprocess
from pathlib import Path

import pytest

SBIN = Path(__file__).resolve().parents[1] / "server" / "sbin"


def run(helper, *args, env=None):
    return subprocess.run([str(SBIN / helper), *args], capture_output=True, text=True,
                          env={**os.environ, **(env or {})})


def test_collector_setup_dry_run():
    res = run("haic-monitor", "setup", "--url", "https://grafana.example.net", "--retention", "30",
              env={"HAIC_MONITOR_DRY_RUN": "1"})
    assert res.returncode == 0, res.stderr
    out = res.stdout
    vm = [l for l in out.splitlines() if l.startswith("ExecStart=/usr/bin/victoria-metrics")][0]
    assert "-httpListenAddr=127.0.0.1:8428" in vm and "-retentionPeriod=30d" in vm
    assert "-promscrape.config=/etc/victoria-metrics/haic/scrape.yml" in vm
    for env in ("GF_SERVER_HTTP_ADDR=127.0.0.1", "GF_USERS_ALLOW_SIGN_UP=false", "GF_AUTH_ANONYMOUS_ENABLED=false",
                "GF_ANALYTICS_REPORTING_ENABLED=false", "GF_SECURITY_ADMIN_PASSWORD__FILE=/etc/grafana/haic-admin-password",
                "GF_SERVER_ROOT_URL=https://grafana.example.net/"):
        assert f"Environment={env}" in out
    assert "url: http://127.0.0.1:8428" in out and "uid: haic-vm" in out
    dash = json.loads(out.split("### dashboard\n", 1)[1])
    assert dash["uid"] == "haic-servers" and len(dash["panels"]) >= 8
    exprs = " ".join(t["expr"] for p in dash["panels"] for t in p["targets"])
    assert "haic_health_status" in exprs and 'up{job=~"haic-.*"' in exprs


@pytest.mark.parametrize("args", [
    ("setup", "--url", "http://grafana.example.net/"),
    ("setup", "--url", "https://grafana.example.net/path"),
    ("setup", "--retention", "0"),
    ("setup", "--retention", "90d"),
    ("setup", "--listen", "0.0.0.0:3000"),
    ("target-add", "web1"),
    ("target-add", "Owl", "192.0.2.1"),
    ("target-add", "web1", "web1.example.net"),
    ("target-add", "web1", "300.1.1.1"),
    ("target-del",),
    ("target-del", "../x"),
    ("target-list", "x"),
    ("status", "x"),
    ("remove", "x"),
    ("admin-reset", "x"),
    ("admin-reset", "--new", "x"),
    ("exec", "id"),
    (),
])
def test_collector_rejects(args):
    res = run("haic-monitor", *args, env={"HAIC_MONITOR_DRY_RUN": "1"})
    assert res.returncode == 2, (args, res.stdout, res.stderr)


@pytest.mark.parametrize("args", [
    ("setup", "x"), ("status", "x"), ("export",), ("export", "age1short"), ("export", "age1" + "q" * 58, "x"),
    ("remove", "x"), ("exec", "id"), (),
])
def test_agent_rejects(args):
    res = run("haic-agent", *args)
    assert res.returncode == 2, (args, res.stdout, res.stderr)


@pytest.mark.parametrize("args", [
    ("allow", "metrics"),                                  # never to everybody
    ("allow", "metrics", "from", "10.0.0.0/8"),            # not a network
    ("allow", "metrics", "from", "2001:db8::/64"),
    ("allow", "metrics", "from", "x"),
    ("allow", "node-exporter", "from", "192.0.2.1"),
])
def test_firewall_metrics_only_from_one_address(args):
    res = run("haic-firewall", *args)
    assert res.returncode == 2, (args, res.stdout, res.stderr)


INV = """servers:
  web1: {host: web1.example.net, address: 192.0.2.10, roles: [web, monitoring-agent]}
  srv2: {host: srv2.example.net, address: 198.51.100.7, roles: [monitoring, monitoring-agent]}
"""


@pytest.fixture
def fake(monkeypatch, tmp_path):
    from haic import audit, remote, server

    (tmp_path / "inventory.yaml").write_text(INV)
    monkeypatch.setenv("HAIC_CONFIG", str(tmp_path))
    monkeypatch.setenv("HAIC_ENV_FILE", "/dev/null")
    monkeypatch.setenv("HAIC_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    audit._logger = None
    calls = []
    sealed = "-----BEGIN AGE ENCRYPTED FILE-----\nAGENTCREDS\n-----END AGE ENCRYPTED FILE-----\n"

    async def helper(srv, name, *args, timeout=60, input=None):
        calls.append((srv, name, args, input))
        if name == "haic-secret":
            return remote.Result(0, "age1" + "q" * 58 + "\n", "")
        if args[:1] == ("export",):
            return remote.Result(0, sealed, "")
        return remote.Result(0, f"{name} {args[0]} ok", "")

    monkeypatch.setattr(server, "_helper", helper)
    yield server, calls, sealed, tmp_path
    audit._logger = None


def test_monitoring_link_remote_agent(fake):
    server, calls, sealed, tmp = fake
    out = asyncio.run(server.monitoring_link(agent="web1", collector="srv2"))
    assert [c[:3] for c in calls] == [
        ("web1", "haic-agent", ("setup",)),
        ("web1", "haic-firewall", ("allow", "metrics", "from", "198.51.100.7")),
        ("srv2", "haic-secret", ("pubkey",)),
        ("web1", "haic-agent", ("export", "age1" + "q" * 58)),
        ("srv2", "haic-monitor", ("target-add", "web1", "192.0.2.10")),
    ]
    assert calls[-1][3] == sealed.encode() and "AGENTCREDS" not in out
    assert "AGENTCREDS" not in (tmp / "audit.jsonl").read_text()


def test_monitoring_link_collector_itself(fake):
    server, calls, _, _ = fake
    asyncio.run(server.monitoring_link(agent="srv2", collector="srv2"))
    assert not any(c[1] == "haic-firewall" for c in calls)
    assert calls[-1][2] == ("target-add", "srv2", "127.0.0.1")


def test_monitoring_link_collector_ip_override(fake):
    server, calls, _, _ = fake
    asyncio.run(server.monitoring_link(agent="web1", collector="srv2", collector_ip="203.0.113.5"))
    assert calls[1][2] == ("allow", "metrics", "from", "203.0.113.5")


def test_generated_password_has_no_ambiguous_characters():
    import re
    script = (SBIN / "haic-monitor").read_text()
    fn = script[script.index("gen_password() {"):]
    fn = fn[:fn.index("\n}\n") + 3]
    for _ in range(20):
        pw = subprocess.run(["bash", "-c", fn + "gen_password"], capture_output=True, text=True).stdout
        assert len(pw) == 32 and not re.search(r"[lI10Oo]", pw) and re.fullmatch(r"[A-Za-z0-9]+", pw)


def test_logs_setup_dry_run():
    res = run("haic-monitor", "logs-setup", "--url", "https://logs.example.net", "--retention", "14",
              env={"HAIC_MONITOR_DRY_RUN": "1"})
    assert res.returncode == 0, res.stderr
    unit = res.stdout.split("### datasource", 1)[0]
    start = [l for l in unit.splitlines() if l.startswith("ExecStart=")][0]
    assert "-httpListenAddr=127.0.0.1:9428" in start and "-retentionPeriod=14d" in start and "-envflag.enable" in start
    assert "password" not in start.lower()                       # credentials only in the environment file
    for h in ("User=_victoria-logs", "EnvironmentFile=/etc/victoria-logs/haic.env", "ProtectSystem=strict",
              "NoNewPrivileges=yes", "CapabilityBoundingSet="):
        assert h in unit
    ds = res.stdout.split("### datasource\n", 1)[1]
    assert "type: victoriametrics-logs-datasource" in ds and "basicAuth: true" in ds


def test_victoria_logs_pins():
    script = (SBIN / "haic-monitor").read_text()
    assert "VL_VERSION=v1.54.0" in script
    assert "VL_ARCHIVE_SHA256=739e78c82294520b6079bc8a6ae32a1f9fb95a543092929a53a2fe9ab7383016" in script
    assert "VL_BINARY_SHA256=46aaf57c79c30c81dd047f150fcedff065f182369fb9e65a0de4032f91d40005" in script


@pytest.mark.parametrize("args", [
    ("logs-setup",),                                             # --url is required
    ("logs-setup", "--url", "http://logs.example.net/"),
    ("logs-setup", "--url", "https://logs.example.net/", "--retention", "x"),
    ("logs-export",), ("logs-export", "age1short"),
])
def test_logs_rejects(args):
    res = run("haic-monitor", *args, env={"HAIC_MONITOR_DRY_RUN": "1"})
    assert res.returncode == 2, (args, res.stdout, res.stderr)


@pytest.mark.parametrize("args", [("logs-setup", "x"), ("logs-remove", "x")])
def test_agent_logs_rejects(args):
    res = run("haic-agent", *args)
    assert res.returncode == 2, (args, res.stdout, res.stderr)


def test_logs_link_hands_over_only_ciphertext(fake):
    server, calls, sealed, tmp = fake
    asyncio.run(server.logs_link(agent="web1", collector="srv2"))
    assert [c[:3] for c in calls] == [
        ("web1", "haic-secret", ("pubkey",)),
        ("srv2", "haic-monitor", ("logs-export", "age1" + "q" * 58)),
        ("web1", "haic-agent", ("logs-setup",)),
    ]
    assert "AGENTCREDS" not in (tmp / "audit.jsonl").read_text()


@pytest.mark.parametrize("args", [(), ("status", "x"), ("reboot", "now"), ("reboot", "--force", "x"),
                                  ("cancel", "x"), ("poweroff",), ("shutdown",)])
def test_power_rejects(args):
    res = run("haic-power", *args)
    assert res.returncode == 2, (args, res.stdout, res.stderr)


def test_power_status_runs_unprivileged():
    res = run("haic-power", "status")
    assert res.returncode == 0, res.stderr
    keys = {l.split("=", 1)[0] for l in res.stdout.splitlines()}
    assert {"boot_id", "uptime_minutes", "kernel", "reboot_needed", "blockers", "scheduled"} <= keys


def test_reboot_is_an_ask_rule_in_the_controller():
    settings = json.loads((SBIN.parents[1] / "docker" / "managed-settings.json").read_text())
    assert "mcp__haic__server_reboot" in settings["permissions"]["ask"]
    assert "mcp__haic__server_reboot" not in settings["permissions"]["allow"]


def test_server_reboot_waits_for_a_new_boot(fake, monkeypatch):
    server, calls, _, _ = fake
    from haic import remote
    boots = iter(["old", "old", "new"])

    async def helper(srv, name, *args, timeout=60, input=None):
        calls.append((srv, name, args))
        if args == ("status",):
            return remote.Result(0, f"boot_id={next(boots)}\nuptime_minutes=1\nkernel=k\nreboot_needed=no\n", "")
        return remote.Result(0, "reboot scheduled in 60 seconds", "")

    async def no_sleep(_):
        return None

    async def health(srv):
        return {"status": "ok"}

    monkeypatch.setattr(server, "_helper", helper)
    monkeypatch.setattr(server.asyncio, "sleep", no_sleep)
    monkeypatch.setattr(server, "health_check", health)
    out = asyncio.run(server.server_reboot(server="web1"))
    assert ("web1", "haic-power", ("reboot",)) in calls
    assert "web1 is back" in out and "'status': 'ok'" in out


def test_journal_upload_keeps_retrying():
    # the default start limit gave up for good after 5 quick failures (seen
    # after a reboot); the agent's drop-in lifts it, logs-remove deletes it
    src = (Path(__file__).resolve().parents[1] / "server" / "sbin" / "haic-agent").read_text()
    body = subprocess.run(["sed", "-n", "/^render_upload_dropin() {/,/^}/p"],
                          input=src, capture_output=True, text=True).stdout
    out = subprocess.run(["bash", "-c", body + "\nrender_upload_dropin"], capture_output=True, text=True).stdout
    assert out.splitlines()[1:] == ["[Unit]", "StartLimitIntervalSec=0", "After=nss-lookup.target"]
    setup = src[src.index("cmd_logs_setup() {"):src.index("cmd_logs_remove() {")]
    assert 'render_upload_dropin > "$UPLOAD_DROPIN"' in setup and "reset-failed systemd-journal-upload" in setup
    remove = src[src.index("cmd_logs_remove() {"):]
    assert '"${UPLOAD_DROPIN:?}"' in remove[:remove.index("\n}\n")]
