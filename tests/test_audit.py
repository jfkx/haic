import asyncio
import json

import pytest

from haic import audit


@pytest.fixture
def log(tmp_path, monkeypatch):
    path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("HAIC_AUDIT_LOG", str(path))
    return path


def test_audited_records_success_and_error(log):
    @audit.audited(lambda: "test")
    async def do(server: str, value: int = 1) -> str:
        if value < 0:
            raise ValueError("negative")
        return f"done {server} {value}"

    assert asyncio.run(do("web1", value=2)) == "done web1 2"
    assert asyncio.run(do(server="web1")) == "done web1 1"
    with pytest.raises(ValueError):
        asyncio.run(do("web2", -1))

    lines = [json.loads(x) for x in log.read_text().splitlines()]
    assert [e["ok"] for e in lines] == [True, True, False]
    assert lines[0]["args"] == {"server": "web1", "value": 2}
    assert lines[1]["args"] == {"server": "web1"}
    assert lines[2]["error"] == "negative"
    assert lines[0]["tool"] == "do" and lines[0]["instance"] == "test"
    assert all("ts" in e and "duration_ms" in e for e in lines)


def test_read_newest_first_with_filters_and_rotation(log, monkeypatch):
    monkeypatch.setattr(audit, "MAX_BYTES", 300)
    audit._logger = None
    for i in range(20):
        audit.record({"tool": "t1" if i % 2 else "t2", "args": {"server": f"s{i % 3}"}, "i": i})
    assert log.with_name("audit.jsonl.1").exists()       # rotated
    entries = audit.read(limit=100)
    assert [e["i"] for e in entries] == list(range(19, -1, -1))
    assert all(e["tool"] == "t1" for e in audit.read(tool="t1"))
    assert {e["args"]["server"] for e in audit.read(server="s1")} == {"s1"}
    assert len(audit.read(limit=3)) == 3
    audit._logger = None


def test_write_tools_are_audited(log, monkeypatch):
    from haic import server

    monkeypatch.setenv("HAIC_ENV_FILE", "/dev/null")
    monkeypatch.delenv("HAIC_CONFIG", raising=False)
    from mcp.server.mcpserver.exceptions import ToolError

    with pytest.raises(ToolError):
        asyncio.run(server.site_add(server="nope", site="example.cz", php="8.4"))
    e = server.audit_log(limit=1)[0]
    assert e["tool"] == "site_add" and e["ok"] is False
    assert e["args"]["site"] == "example.cz"
    audit._logger = None
