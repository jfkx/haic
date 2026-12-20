import os
import re
import subprocess
from pathlib import Path

import pytest

SBIN = Path(__file__).resolve().parents[1] / "server" / "sbin"


def run(helper, *args, env_name="HAIC_GUARD_DRY_RUN"):
    env = {**os.environ, env_name: "1"}
    return subprocess.run([str(SBIN / helper), *args], capture_output=True, text=True, env=env)


def setup_parts(*args):
    out = run("haic-guard", "setup", *args).stdout
    parts = {}
    filt, rest = out.split("### ", 1)[0], "### " + out.split("### ", 1)[1]
    parts["haic-named-axfr.conf"] = filt
    for chunk in rest.split("### ")[1:]:
        name, body = chunk.split("\n", 1)
        parts[name] = body
    return parts


def test_setup_renders_jails_and_filters():
    parts = setup_parts()
    filt, jail = parts["haic-named-axfr.conf"], parts["jail"]
    assert "/AXFR/" in filt and "IXFR" not in filt.split("failregex", 1)[1].splitlines()[0]
    assert "journalmatch = _SYSTEMD_UNIT=named.service" in filt
    for name in ("nginx-forbidden", "nginx-botsearch", "nginx-bad-request", "haic-scanner", "haic-unknown-host",
                 "nginx-limit-req", "haic-named-axfr", "recidive"):
        assert f"[{name}]" in jail
    assert "logpath  = /var/log/nginx/*error.log" in jail
    assert "protocol = tcp" in jail
    assert jail.count("ignoreip = 127.0.0.1/8 ::1 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7") == 9
    # [DEFAULT] covers jails haic does not define (sshd)
    assert jail.split("[DEFAULT]", 1)[1].split("\n[", 1)[0].count("ignoreip = ") == 1
    assert "named-refused" not in jail
    # repeat offenders: longer bans, history kept long enough
    assert "bantime.increment = true" in jail and "bantime.maxtime   = 4w" in jail
    assert "dbpurgeage = 30d" in parts["haic.conf"]


def test_unknown_host_jail_reads_the_main_access_log_only():
    jail = setup_parts()["jail"]
    block = jail.split("[haic-unknown-host]", 1)[1].split("\n[", 1)[0]
    assert "logpath  = /var/log/nginx/access.log" in block and "maxretry = 3" in block


def scanner_regex():
    conf = setup_parts()["haic-scanner.conf"]
    vals = dict(re.findall(r"^(_anywhere|_toplevel|failregex) = (.*)$", conf, re.M))
    rx = vals["failregex"].replace("%(_anywhere)s", vals["_anywhere"]).replace("%(_toplevel)s", vals["_toplevel"])
    # fail2ban: <HOST> = the address, and the date is cut out of the line
    return re.compile(rx.replace("<HOST>", r"(?P<host>\S+)"))


@pytest.mark.parametrize("request_line, status", [
    ("GET /.env HTTP/1.1", 403), ("GET /.git/config HTTP/1.1", 403), ("GET /config.json HTTP/1.1", 404),
    ("GET /env.js HTTP/1.1", 404), ("GET /runtime-config.js HTTP/1.1", 404), ("GET /.svn/wc.db HTTP/1.1", 403),
    ("GET /api/.env.production HTTP/1.1", 404), ("GET /.aws/credentials HTTP/1.1", 403),
    ("POST /vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php HTTP/1.1", 404),
    ("GET /wp-config.php.bak HTTP/1.1", 404), ("GET /actuator/env HTTP/1.1", 404),
    ("GET /backup.sql HTTP/1.1", 404), ("GET /.env?x=1 HTTP/1.1", 403), ("GET /phpinfo.php HTTP/1.1", 404),
])
def test_scanner_filter_matches_probes(request_line, status):
    line = f'34.34.247.142 - - [] "{request_line}" {status} 153 "-" "Mozilla/5.0" "d4nd.cz"'
    m = scanner_regex().search(line)
    assert m and m.group("host") == "34.34.247.142"


@pytest.mark.parametrize("request_line, status", [
    ("GET / HTTP/2.0", 200), ("GET /.well-known/acme-challenge/abc HTTP/1.1", 404),
    ("GET /assets/config.json HTTP/2.0", 404), ("GET /js/env.js HTTP/2.0", 404),
    ("GET /config.json HTTP/2.0", 200), ("GET /.github/workflows HTTP/1.1", 404),
    ("GET /wp-config.php HTTP/1.1", 200), ("GET /environment HTTP/1.1", 404),
    ("GET /robots.txt HTTP/1.1", 404), ("GET /docs/backup.sql.html HTTP/1.1", 404),
])
def test_scanner_filter_ignores_normal_requests(request_line, status):
    line = f'9.9.9.9 - - [] "{request_line}" {status} 1 "-" "Mozilla/5.0" "d4nd.cz"'
    assert not scanner_regex().search(line)


def test_dns_options_have_rate_limit():
    out = run("haic-dns", "secondary-del", "192.0.2.1", env_name="HAIC_DNS_DRY_RUN").stdout
    assert "rate-limit {" in out
    assert "responses-per-second 20;" in out
    assert "exempt-clients { 127.0.0.1; ::1; };" in out


@pytest.mark.parametrize(
    "args",
    [
        ("unban",),
        ("unban", "1.2.3.4; id"),
        ("unban", "999.1.1.1"),
        ("unban", "example.com"),
        ("unban", "--all"),
        ("setup", "x"),
        ("trust",),
        ("trust", "0.0.0.0/0"),
        ("trust", "85.70.69.46", "x"),
        ("untrust", "1.2.3.4;id"),
        ("setup", "--trusted"),
        ("setup", "--trusted", "85.70.69.46", "x"),
        ("setup", "--trusted", "0.0.0.0/0"),
        ("setup", "--trusted", "85.0.0.0/4"),
        ("setup", "--trusted", "2001:db8::/16"),
        ("setup", "--trusted", "85.70.69.46;id"),
        ("setup", "--trusted", "example.com"),
        ("setup", "--trusted", ",".join(f"10.0.0.{i}" for i in range(21))),
        ("status", "x"),
        ("ban", "1.2.3.4"),
        ("stop",),
        (),
    ],
)
def test_rejects(args):
    res = run("haic-guard", *args)
    assert res.returncode == 2, (args, res.stdout, res.stderr)


def test_trusted_addresses_are_never_banned():
    jail = setup_parts("--trusted", "85.70.69.46,2001:db8::/48")["jail"]
    lines = [l for l in jail.splitlines() if l.startswith("ignoreip = ")]
    assert len(lines) == 9
    assert all(l.endswith(" fc00::/7 85.70.69.46 2001:db8::/48") for l in lines)
    plain = setup_parts("--trusted", "none")["jail"]
    assert "85.70.69.46" not in plain
