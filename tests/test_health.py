from haic import health

OUT = "ok\tdisk\t/ 51% used\nwarn\tcert:x\texpires in 15 days\ncrit\tservice:nginx\tfailed\ngarbage line\nok\tload\t1.0\n"


def test_parse_and_summarize():
    checks = health.parse(OUT)
    assert [c.name for c in checks] == ["disk", "cert:x", "service:nginx", "load"]
    s = health.summarize(checks)
    assert s["status"] == "crit"
    assert [p["name"] for p in s["problems"]] == ["service:nginx", "cert:x"]   # crit first
    assert s["ok"] == 2 and "checks" not in s
    assert len(health.summarize(checks, verbose=True)["checks"]) == 4


def test_worst():
    assert health.worst(["ok", "ok"]) == "ok"
    assert health.worst(["ok", "warn"]) == "warn"
    assert health.worst([]) == "ok"


def test_server_and_controller_counts():
    checks = health.parse(OUT) + [health.Check("ok", "helpers", "up to date", "controller")]
    s = health.summarize(checks)
    assert s["server_checks"] == 4                # what haic-health itself reports
    assert s["controller_checks"] == ["helpers"]
    assert s["ok"] == 3
