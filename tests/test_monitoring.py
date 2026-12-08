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
    ("target-add", "owl"),
    ("target-add", "Owl", "192.0.2.1"),
    ("target-add", "owl", "owl.example.net"),
    ("target-add", "owl", "300.1.1.1"),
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
  owl: {host: owl.example.net, address: 192.0.2.10, roles: [web, monitoring-agent]}
  cat: {host: cat.example.net, address: 198.51.100.7, roles: [monitoring, monitoring-agent]}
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
    out = asyncio.run(server.monitoring_link(agent="owl", collector="cat"))
    assert [c[:3] for c in calls] == [
        ("owl", "haic-agent", ("setup",)),
        ("owl", "haic-firewall", ("allow", "metrics", "from", "198.51.100.7")),
        ("cat", "haic-secret", ("pubkey",)),
        ("owl", "haic-agent", ("export", "age1" + "q" * 58)),
        ("cat", "haic-monitor", ("target-add", "owl", "192.0.2.10")),
    ]
    assert calls[-1][3] == sealed.encode() and "AGENTCREDS" not in out
    assert "AGENTCREDS" not in (tmp / "audit.jsonl").read_text()


def test_monitoring_link_collector_itself(fake):
    server, calls, _, _ = fake
    asyncio.run(server.monitoring_link(agent="cat", collector="cat"))
    assert not any(c[1] == "haic-firewall" for c in calls)
    assert calls[-1][2] == ("target-add", "cat", "127.0.0.1")


def test_monitoring_link_collector_ip_override(fake):
    server, calls, _, _ = fake
    asyncio.run(server.monitoring_link(agent="owl", collector="cat", collector_ip="203.0.113.5"))
    assert calls[1][2] == ("allow", "metrics", "from", "203.0.113.5")


def test_generated_password_has_no_ambiguous_characters():
    import re
    script = (SBIN / "haic-monitor").read_text()
    fn = script[script.index("gen_password() {"):]
    fn = fn[:fn.index("\n}\n") + 3]
    for _ in range(20):
        pw = subprocess.run(["bash", "-c", fn + "gen_password"], capture_output=True, text=True).stdout
        assert len(pw) == 32 and not re.search(r"[lI10Oo]", pw) and re.fullmatch(r"[A-Za-z0-9]+", pw)
