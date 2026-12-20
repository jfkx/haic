"""service_restart tool: modes, validation errors, status on failure."""

import asyncio

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from haic import audit, remote, server


@pytest.fixture
def calls(monkeypatch, tmp_path):
    monkeypatch.setenv("HAIC_ENV_FILE", "/dev/null")
    monkeypatch.setenv("HAIC_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    audit._logger = None
    seen = []
    results = {}

    async def helper(srv, name, *args, timeout=60, input=None):
        seen.append((srv, name, args))
        return results.get(args, remote.Result(0, f"{args[-1]}: active\n", ""))

    monkeypatch.setattr(server, "_helper", helper)
    yield seen, results
    audit._logger = None


@pytest.mark.parametrize("mode", ["restart", "reload"])
def test_modes(calls, mode):
    seen, _ = calls
    out = asyncio.run(server.service_restart(server="owl", service="php8.4-fpm", mode=mode))
    assert seen == [("owl", "haic-service", (mode, "php8.4-fpm"))]
    assert "php8.4-fpm: active" in out


def test_default_is_restart(calls):
    seen, _ = calls
    asyncio.run(server.service_restart(server="owl", service="nginx"))
    assert seen[0][2] == ("restart", "nginx")


def test_bad_mode_never_reaches_the_server(calls):
    seen, _ = calls
    with pytest.raises(ToolError):
        asyncio.run(server.service_restart(server="owl", service="nginx", mode="stop"))
    assert seen == []


def test_rejected_input_is_not_followed_by_status(calls):
    seen, results = calls
    results[("restart", "sshd")] = remote.Result(2, "", "haic-service: service not allowed: sshd")
    with pytest.raises(ToolError, match="not allowed"):
        asyncio.run(server.service_restart(server="owl", service="sshd"))
    assert len(seen) == 1


def test_failure_returns_status(calls):
    seen, results = calls
    results[("restart", "mariadb")] = remote.Result(1, "", "Job for mariadb.service failed")
    results[("status", "mariadb")] = remote.Result(0, "ActiveState=failed\n---\nlast log lines\n", "")
    with pytest.raises(ToolError) as e:
        asyncio.run(server.service_restart(server="owl", service="mariadb"))
    assert "failed" in str(e.value) and "last log lines" in str(e.value)
    assert seen[-1][2] == ("status", "mariadb")


def test_guard_setup_trusted_args(calls):
    seen, _ = calls
    asyncio.run(server.guard_setup(server="owl"))
    asyncio.run(server.guard_setup(server="owl", trusted=["85.70.69.46", "2001:db8::/48"]))
    asyncio.run(server.guard_setup(server="owl", trusted=[]))
    assert [a for _, _, a in seen] == [("setup",), ("setup", "--trusted", "85.70.69.46,2001:db8::/48"),
                                       ("setup", "--trusted", "none")]


def test_guard_trust_untrust(calls):
    seen, _ = calls
    asyncio.run(server.guard_trust(server="owl", address="85.70.69.46"))
    asyncio.run(server.guard_untrust(server="owl", address="85.70.69.46"))
    assert [a for _, _, a in seen] == [("trust", "85.70.69.46"), ("untrust", "85.70.69.46")]
