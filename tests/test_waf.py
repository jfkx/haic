"""haic-web site WAF: rendering (dry run), report on a real audit log, rejected inputs."""

import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
WEB = ROOT / "server" / "sbin" / "haic-web"
SAMPLE = ROOT / "tests" / "data" / "waf-audit.jsonl"   # recorded with Debian 13's ModSecurity, detect mode


def web(*args, waf=None):
    env = {**os.environ, "HAIC_WEB_DRY_RUN": "1"}
    if waf:
        env["HAIC_WEB_TEST_WAF"] = waf
    return subprocess.run([str(WEB), *args], capture_output=True, text=True, env=env)


def fn(name, *args, stdin=None):
    body = subprocess.run(["sed", "-n", f"/^{name}() {{/,/^}}/p", str(WEB)], capture_output=True, text=True).stdout
    assert body, name
    res = subprocess.run(["bash", "-c", f'set -euo pipefail; WAF_LOG_DIR=/var/log/haic-waf; {body}\n{name} "$@"', "x", *args],
                         capture_output=True, text=True, input=stdin)
    assert res.returncode == 0, res.stderr
    return res.stdout


def test_vhost_without_waf_has_no_modsecurity():
    out = web("site-add", "example.cz", "8.4", "--cert", "example.cz").stdout
    assert "modsecurity" not in out


@pytest.mark.parametrize("mode", ["detect", "block"])
def test_vhost_with_waf(mode):
    out = web("site-add", "example.cz", "8.4", "--cert", "example.cz", waf=mode).stdout
    vhost = out.split("### vhost", 1)[1].split("### pool", 1)[0]
    servers = vhost.split("server {")[1:]
    content = [b for b in servers if "root " in b]
    redirects = [b for b in servers if "return 301" in b]
    assert content and redirects
    assert all("modsecurity on;" in b and "modsecurity_rules_file /etc/nginx/haic-waf/site-example.cz.conf;" in b
               for b in content)
    assert not any("modsecurity" in b for b in redirects)
    assert f"mode {mode}" in vhost


def test_main_rules():
    main = fn("render_waf_main")
    for line in ("SecRuleEngine Off", "SecRequestBodyLimitAction ProcessPartial", "SecResponseBodyAccess Off",
                 "SecResponseBodyMimeType text/none", "SecAuditLogParts AHZ", "SecAuditLogFormat JSON",
                 "SecAuditLog /var/log/haic-waf/audit.log", "SecStatusEngine Off",
                 "Include /usr/share/modsecurity-crs/rules/*.conf"):
        assert line in main, line
    assert "IncludeOptional" not in main            # unsupported by ModSecurity v3
    assert "SecAuditLogParts AHZ" in main and "B" not in main.split("SecAuditLogParts ", 1)[1].split()[0]


def test_site_rules():
    detect = fn("render_waf_site", "example.cz", "detect", "")
    assert "SecRuleEngine DetectionOnly" in detect and "SecRuleRemoveById" not in detect
    assert "msg:'haic-site example.cz host %{REQUEST_HEADERS.host}'" in detect and "phase:5" in detect
    block = fn("render_waf_site", "example.cz", "block", "942100 941160")
    assert "SecRuleEngine On" in block
    assert "SecRuleRemoveById 942100\nSecRuleRemoveById 941160" in block


def test_report_from_real_audit_log():
    out = fn("waf_summary", "example.cz", stdin=SAMPLE.read_text())
    assert "matches=4" in out and "over_threshold=4" in out
    assert "942100 SQL Injection Attack Detected via libinjection [ARGS:id ARGS:password]" in out
    assert "pl.a.test/index.html" in out
    for value in ("hunter2", "UNION", "etc/passwd", "<script", "%3C"):
        assert value not in out, value                  # never matched values or query strings
    assert "matches=0" in fn("waf_summary", "other.cz", stdin=SAMPLE.read_text())
    assert "matches=0" in fn("waf_summary", "example.c", stdin=SAMPLE.read_text())   # no prefix matches


@pytest.mark.parametrize("args", [
    ("site-waf",), ("site-waf", "example.cz"), ("site-waf", "example.cz", "on"),
    ("site-waf", "example.cz", "block", "x"), ("site-waf", "bad_site", "detect"),
    ("site-waf-exclude", "example.cz", "add"), ("site-waf-exclude", "example.cz", "put", "942100"),
    ("site-waf-exclude", "example.cz", "add", "94210"), ("site-waf-exclude", "example.cz", "add", "942100;id"),
    ("site-waf-exclude", "example.cz", "add", "042100"), ("site-waf-exclude", "example.cz", "add", "949110"),
    ("site-waf-exclude", "example.cz", "add", "200002"),
    ("site-waf-report",), ("site-waf-report", "example.cz", "x"),
])
def test_rejects(args):
    res = web(*args)
    assert res.returncode == 2, (args, res.stdout, res.stderr)


def test_packages_allowed():
    src = (ROOT / "server" / "sbin" / "haic-pkg").read_text()
    assert "modsecurity-crs" in src.split("ALLOWED_RE=", 1)[1].splitlines()[0]


def test_messages_name_the_shared_log():
    src = WEB.read_text()
    assert "$WAF_LOG_DIR/$site.log" not in src           # there is no per-site log (ModSecurity ignores it)


def test_raw_audit_spool_is_kept_briefly():
    src = WEB.read_text()
    rot = src[src.index("render_waf_logrotate() {"):]
    rot = rot[:rot.index("\nEOF\n")]
    assert "    daily" in rot and "    rotate 2" in rot and "weekly" not in rot


def test_body_spool_is_on_disk_not_tmp():
    main = fn("render_waf_main")
    assert "SecTmpDir /var/cache/haic-waf/tmp/" in main and "SecTmpDir /tmp/" not in main


def test_site_rules_body_limits_only_with_a_limit():
    assert "SecRequestBodyLimit" not in fn("render_waf_site", "a.cz", "block", "")
    assert "SecRequestBodyLimit 75497472" in fn("render_waf_site", "a.cz", "block", "", "75497472")


def test_access_log_keeps_no_query_strings_or_full_referrers():
    src = WEB.read_text()
    line = next(l for l in src.splitlines() if l.startswith("LOG_FORMAT_LINE="))
    assert '"$request_method $haic_path $server_protocol"' in line and '"$haic_referer"' in line
    assert '"$request"' not in line and "$http_referer" not in line and "$uri" not in line
    maps = src.split("LOG_MAPS='", 1)[1].split("'", 1)[0]
    assert "map $request_uri $haic_path" in maps and "[^?]*" in maps       # original path, query cut off
    assert "map $http_referer $haic_referer" in maps
    assert 'printf \'%s\\n\' "$LOG_MAPS" "$LOG_FORMAT_LINE"' in src


def referrer_map():
    """The referrer map's regexes in order, evaluated like nginx (first match wins)."""
    import re
    src = WEB.read_text()
    line = next(l for l in src.split("LOG_MAPS='", 1)[1].split("'", 1)[0].splitlines() if "$haic_referer" in l)
    rules = re.findall(r'"~([^"]+)" (\S+);', line)
    assert rules and "default -;" in line

    def value(referer: str) -> str:
        for rx, val in rules:
            m = re.search(rx.replace("(?<", "(?P<"), referer)
            if m:
                return "-" if val == "-" else m.group("haic_r")
        return "-"
    return value


@pytest.mark.parametrize("referer, logged", [
    ("https://ref.example/page?q=secret", "https://ref.example"),
    ("http://ref.example:8443/x?y=1", "http://ref.example:8443"),
    ("https://ref.example", "https://ref.example"),
    ("https://ref.example?x=secret", "https://ref.example"),
    ("https://ref.example#frag", "https://ref.example"),
    ("http://203.0.113.5/a", "http://203.0.113.5"),
    ("https://user:pass@evil.example/p", "-"),           # user information: dropped entirely
    ("https://user@ref.example/", "-"),
    ("https://ref.example:8443@evil.example/", "-"),
    ("https://[2001:db8::1]/a", "-"),                     # unrecognized authority
    ("javascript:alert(1)", "-"),
    ("android-app://com.example", "-"),
    ("", "-"),
])
def test_referrer_keeps_only_a_plain_origin(referer, logged):
    assert referrer_map()(referer) == logged
