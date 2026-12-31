"""Firewall on new servers: ufw installable, the extra DNS port of a
secondary opened with `dns`, and haic-health reporting a missing or
inactive ufw."""

import os
import re
import subprocess
from pathlib import Path

import pytest

SBIN = Path(__file__).resolve().parents[1] / "server" / "sbin"


def extract(helper: str, func: str) -> str:
    body = subprocess.run(["sed", "-n", f"/^{func}() {{/,/^}}/p", str(SBIN / helper)],
                          capture_output=True, text=True).stdout
    assert body
    return body


def secondary_options(*args: str) -> str:
    env = {**os.environ, "HAIC_DNS_DRY_RUN": "1"}
    res = subprocess.run([str(SBIN / "haic-dns"), "secondary-setup", "192.0.2.53", *args],
                         capture_output=True, text=True, env=env)
    assert res.returncode == 0, res.stderr
    opts = res.stdout.split("--- haic.conf\n", 1)[0]
    return opts[opts.index("// Managed by"):]                    # the rendered file itself


def extra_port(tmp_path: Path, content: str | None) -> str:
    f = tmp_path / "named.conf.options"
    if content is not None:
        f.write_text(content)
    script = f'''set -euo pipefail
BIND_OPTIONS={f}
{extract("haic-firewall", "extra_dns_port")}
p=$(extra_dns_port)
echo "port=$p"'''
    res = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr
    return res.stdout.strip()


def test_extra_port_from_rendered_secondary_options(tmp_path):
    assert extra_port(tmp_path, secondary_options("--port", "1053")) == "port=1053"


@pytest.mark.parametrize("content", [
    None,                                                       # no bind at all
    "secondary",                                                # placeholder, replaced below
    "// someone else's file\noptions {\n    listen-on port 1053 { any; };\n};\n",
])
def test_no_extra_port(tmp_path, content):
    if content == "secondary":
        content = secondary_options()                           # secondary without --port
    assert extra_port(tmp_path, content) == "port="


def test_dns_rules_use_the_extra_port():
    src = (SBIN / "haic-firewall").read_text()
    dns = re.search(r"^    dns\)(.*?);;", src, re.M | re.S).group(1)
    assert 'rules+=("$p/tcp" "$p/udp")' in dns


def test_ufw_installable():
    src = (SBIN / "haic-pkg").read_text()
    allowed = re.search(r"^ALLOWED_RE='(.*)'$", src, re.M).group(1)
    assert re.fullmatch(allowed, "ufw") and not re.fullmatch(allowed, "ufw-extra")


@pytest.mark.parametrize("ufw, expect", [
    (None, ("warn", "firewall", "no firewall (ufw not installed)")),
    ("Status: inactive", ("warn", "firewall", "ufw installed but not active – nothing is filtered")),
    ("Status: active\n\nTo Action From", ("ok", "firewall", "ufw active")),
])
def test_health_firewall(tmp_path, ufw, expect):
    # PATH with grep only, so a ufw on the test machine is never found
    (tmp_path / "grep").symlink_to(subprocess.run(["which", "grep"], capture_output=True, text=True).stdout.strip())
    stub = f"ufw() {{ printf '%s\\n' '{ufw}'; }}" if ufw else ""
    script = f'''set -euo pipefail
PATH={tmp_path}
out() {{ printf '%s\\t%s\\t%s\\n' "$1" "$2" "$3"; }}
{stub}
{extract("haic-health", "firewall_check")}
firewall_check'''
    res = subprocess.run(["/bin/bash", "-c", script], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr
    assert tuple(res.stdout.rstrip("\n").split("\t")) == expect
