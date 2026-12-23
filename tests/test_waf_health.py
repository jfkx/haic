"""haic-health waf_checks: configured WAF mode vs. what is rendered."""

import subprocess
from pathlib import Path

import pytest

H = Path(__file__).resolve().parents[1] / "server" / "sbin" / "haic-health"


def checks(root: Path) -> list[tuple[str, str, str]]:
    body = subprocess.run(["sed", "-n", "/^waf_checks() {/,/^}/p", str(H)], capture_output=True, text=True).stdout
    assert body
    script = f'''set -euo pipefail
WAF_STATE_DIR={root}/state; WAF_VHOSTS={root}/avail; WAF_RULES={root}/waf; WAF_INCLUDE={root}/conf.d/haic-waf.conf
WAF_MODULES={root}/modules
out() {{ printf '%s\\t%s\\t%s\\n' "$1" "$2" "$3"; }}
{body}
waf_checks'''
    res = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr
    return [tuple(l.split("\t")) for l in res.stdout.splitlines()]


@pytest.fixture
def root(tmp_path):
    for d in ("state", "avail", "waf", "conf.d", "modules"):
        (tmp_path / d).mkdir()
    (tmp_path / "conf.d/haic-waf.conf").write_text("modsecurity_rules_file x;\n")
    (tmp_path / "modules/50-mod-http-modsecurity.conf").write_text("load_module modules/ngx_http_modsecurity_module.so;\n")
    return tmp_path


def site(root, name, mode, engine=None, blocks=1):
    (root / "state" / f"{name}.env").write_text(f"site={name}\n" + (f"waf={mode}\n" if mode else ""))
    rules = root / "waf" / f"site-{name}.conf"
    v = "server {}\n"
    if blocks:
        v = "".join(f"server {{\n    modsecurity on;\n    modsecurity_rules_file {rules};\n}}\n" for _ in range(blocks))
    (root / "avail" / f"haic-{name}.conf").write_text(v)
    if engine:
        rules.write_text(f"SecRuleEngine {engine}\n")


def test_consistent_sites(root):
    site(root, "a.cz", "detect", "DetectionOnly", blocks=3)
    site(root, "b.cz", "block", "On")
    site(root, "c.cz", None, blocks=0)                       # off by default: no line
    assert checks(root) == [("ok", "waf:a.cz", "detect (DetectionOnly, 3 server blocks)"),
                            ("ok", "waf:b.cz", "block (On, 1 server blocks)")]


@pytest.mark.parametrize("engine, blocks, missing, expect", [
    ("DetectionOnly", 1, None, "engine DetectionOnly, expected On"),   # generated mode lags
    ("On", 0, None, "does not include the site rules"),                # vhost without WAF
    (None, 1, None, "engine missing"),                                  # rules file gone
    ("On", 1, "conf.d/haic-waf.conf", "shared rules include missing"),
    ("On", 1, "modules/50-mod-http-modsecurity.conf", "module not enabled"),
])
def test_drift_is_crit(root, engine, blocks, missing, expect):
    site(root, "a.cz", "block", engine, blocks=blocks)
    if missing:
        (root / missing).unlink()
    [(lvl, name, detail)] = checks(root)
    assert lvl == "crit" and name == "waf:a.cz" and expect in detail and "site-waf a.cz block" in detail


def test_off_site_with_leftover_waf_lines_warns(root):
    site(root, "a.cz", "off", "On", blocks=1)
    [(lvl, _, detail)] = checks(root)
    assert lvl == "warn" and "configured off" in detail
