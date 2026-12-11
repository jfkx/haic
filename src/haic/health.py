"""Health check summary: parses haic-health output and ranks problems."""

from __future__ import annotations

from dataclasses import asdict, dataclass

LEVELS = {"ok": 0, "warn": 1, "crit": 2}


@dataclass
class Check:
    status: str          # ok | warn | crit
    name: str
    detail: str
    # "server" = haic-health on the server (the checks its alerts and the
    # daily summary count); "controller" = added by the MCP server
    source: str = "server"


def parse(text: str) -> list[Check]:
    checks = []
    for line in text.splitlines():
        parts = line.split("\t", 2)
        if len(parts) == 3 and parts[0] in LEVELS:
            checks.append(Check(*parts))
    return checks


def worst(statuses) -> str:
    return max(statuses, key=lambda s: LEVELS.get(s, 2), default="ok")


def summarize(checks: list[Check], verbose: bool = False) -> dict:
    problems = sorted((c for c in checks if c.status != "ok"), key=lambda c: -LEVELS[c.status])
    out = {
        "status": worst(c.status for c in checks),
        "problems": [asdict(c) for c in problems],
        "ok": sum(c.status == "ok" for c in checks),
        # kept apart so the count matches the server's own alerts / daily summary
        "server_checks": sum(c.source == "server" for c in checks),
        "controller_checks": [c.name for c in checks if c.source == "controller"],
    }
    if verbose:
        out["checks"] = [asdict(c) for c in checks]
    return out
