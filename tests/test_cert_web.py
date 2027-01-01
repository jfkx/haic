"""Tests of haic-cert and haic-web: input validation and dry run.

The dry run (HAIC_CERT_DRY_RUN / HAIC_WEB_DRY_RUN = 1) prints the certbot
command / rendered configuration without touching the system; under sudo
(uid 0) the variables are ignored.
"""

import os
import re
import subprocess
from pathlib import Path

import pytest

SBIN = Path(__file__).resolve().parents[1] / "server" / "sbin"


def run(helper: str, *args: str) -> subprocess.CompletedProcess:
    env = {**os.environ, "HAIC_CERT_DRY_RUN": "1", "HAIC_WEB_DRY_RUN": "1"}
    return subprocess.run([str(SBIN / helper), *args], capture_output=True, text=True, env=env)


def ok(helper: str, *args: str) -> str:
    res = run(helper, *args)
    assert res.returncode == 0, res.stderr
    return res.stdout


# ---------------------------------------------------------------- haic-cert

def test_cert_issue_staging_command():
    out = ok("haic-cert", "issue", "Example.CZ", "staging", "example.cz", "*.Example.cz.")
    assert out.startswith("certbot certonly --non-interactive --agree-tos")
    assert "--dns-rfc2136 --dns-rfc2136-credentials /etc/letsencrypt/haic/rfc2136.ini" in out
    assert "--cert-name example.cz" in out
    assert "--test-cert" in out
    assert r"-d example.cz -d \*.example.cz" in out


def test_cert_issue_production_has_no_test_cert():
    assert "--test-cert" not in ok("haic-cert", "issue", "prod", "production", "example.cz")


@pytest.mark.parametrize(
    "args",
    [
        ("issue",),
        ("issue", "name", "staging"),
        ("issue", "name", "prod", "example.cz"),
        ("issue", "-name", "staging", "example.cz"),
        ("issue", "a..b", "staging", "example.cz"),
        ("issue", "name", "staging", "example"),
        ("issue", "name", "staging", "*example.cz"),
        ("issue", "name", "staging", "a.*.example.cz"),
        ("issue", "name", "staging", "example.cz;id"),
        ("issue", "name", "staging", "--server=https://evil"),
        ("issue", "name", "staging", *[f"d{i}.example.cz" for i in range(21)]),
        ("setup",),
        ("setup", "not-an-email"),
        ("setup", "a@b"),
        ("delete", "../x"),
        ("delete",),
        ("list", "x"),
        ("renew-test", "--force"),
        ("show",),
        ("show", "../etc"),
        ("show", "a", "b"),
        ("renew-test", "a", "b"),
        ("renew-test", "../x"),
        ("revoke", "x"),
        (),
        ("setup", "a@example.cz", "not-an-ip"),
        ("setup", "a@example.cz", "300.1.1.1"),
        ("setup", "a@example.cz", "192.0.2.1", "x"),
        ("key-import", "x"),
        ("status", "x"),
    ],
)
def test_cert_rejects(args):
    res = run("haic-cert", *args)
    assert res.returncode == 2, (args, res.stdout, res.stderr)
    assert res.stderr


# ---------------------------------------------------------------- haic-web

def test_site_add_php_http():
    out = ok("haic-web", "site-add", "Example.CZ.", "8.4", "www.example.cz")
    user = out.splitlines()[0].removeprefix("### user ")
    assert user.startswith("w") and len(user) == 9
    assert "server_name example.cz www.example.cz;" in out
    assert "listen 443" not in out
    assert "fastcgi_pass unix:/run/php/haic-example.cz.sock;" in out
    assert "root /srv/www/example.cz/web/www/public;" in out
    assert "[example.cz]" in out
    assert f"user = {user}" in out
    assert "php_admin_value[open_basedir] = /srv/www/example.cz/" in out


def test_site_add_tls_redirects():
    out = ok("haic-web", "site-add", "example.cz", "8.4", "--cert", "example.cz", "--no-subdomains", "*.example.cz")
    assert "return 301 https://$host$request_uri;" in out
    assert "listen 443 ssl;" in out
    assert "ssl_certificate /etc/letsencrypt/live/example.cz/fullchain.pem;" in out
    assert "server_name example.cz *.example.cz;" in out


def test_site_add_renders_logrotate():
    out = ok("haic-web", "site-add", "example.cz", "8.4")
    user = out.splitlines()[0].removeprefix("### user ")
    lr = out.split("### logrotate\n", 1)[1]
    assert lr.splitlines()[1] == "/srv/www/example.cz/logs/*.log {"
    assert f"su {user} {user}" in lr
    assert "copytruncate" in lr


def test_site_add_php_limits():
    out = ok("haic-web", "site-add", "example.cz", "8.4", "--memory", "512", "--upload", "200",
             "--workers", "25", "www.example.cz")
    assert "php_admin_value[memory_limit] = 512M" in out
    assert "php_admin_value[upload_max_filesize] = 200M" in out
    assert "php_admin_value[post_max_size] = 208M" in out
    assert "pm.max_children = 25" in out
    assert "client_max_body_size 208m;" in out
    assert "server_name example.cz www.example.cz;" in out


def test_site_add_default_limits():
    out = ok("haic-web", "site-add", "example.cz", "8.4")
    assert "php_admin_value[memory_limit] = 256M" in out
    assert "pm.max_children = 10" in out
    assert "client_max_body_size 72m;" in out


def test_site_add_static_has_no_php():
    out = ok("haic-web", "site-add", "static.cz", "none")
    assert "fastcgi" not in out
    assert "### pool" not in out
    assert "try_files $uri $uri/ =404;" in out


def test_site_user_is_stable():
    a = ok("haic-web", "site-add", "example.cz", "none").splitlines()[0]
    b = ok("haic-web", "site-add", "EXAMPLE.cz", "8.4").splitlines()[0]
    c = ok("haic-web", "site-add", "other.cz", "none").splitlines()[0]
    assert a == b != c


def test_wildcard_alias_is_not_globbed(tmp_path):
    (tmp_path / "x.example.cz").write_text("")
    res = subprocess.run(
        [str(SBIN / "haic-web"), "site-add", "example.cz", "none", "--no-subdomains", "*.example.cz"],
        capture_output=True, text=True, cwd=tmp_path, env={**os.environ, "HAIC_WEB_DRY_RUN": "1"},
    )
    assert "server_name example.cz *.example.cz;" in res.stdout


def vhost_of(out: str) -> str:
    return out.split("### vhost\n", 1)[1].split("### ", 1)[0]


def test_site_add_subdomains_by_default():
    out = vhost_of(ok("haic-web", "site-add", "example.cz", "8.4", "--cert", "example.cz", "www.example.cz"))
    main, sub = out.split("# Subdomains:", 1)
    assert "server_name example.cz www.example.cz;" in main
    assert "root /srv/www/example.cz/web/www/public;" in main
    regex = r'server_name "~^(?<haic_sub>[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)\.example\.cz$";'
    assert sub.count(regex) == 2                           # HTTP redirect + HTTPS
    assert "root /srv/www/example.cz/web/$haic_sub/public;" in sub
    assert "fastcgi_pass unix:/run/php/haic-example.cz.sock;" in sub      # same pool
    assert "ssl_certificate /etc/letsencrypt/live/example.cz/fullchain.pem;" in sub
    for block in (main, sub):
        assert "disable_symlinks if_not_owner from=/srv/www/example.cz;" in block
        assert "access_log /var/log/nginx/example.cz.access.log haic;" in block


def test_subdomain_regex_matches_single_labels_only():
    out = vhost_of(ok("haic-web", "site-add", "example.cz", "none"))
    pattern = re.search(r'server_name "~(.+)";', out).group(1).replace("(?<", "(?P<")
    for host in ("portal.example.cz", "www.example.cz", "a.example.cz", "x-1.example.cz"):
        assert re.match(pattern, host), host
    for host in ("example.cz", "a.b.example.cz", "-a.example.cz", "a-.example.cz", "portalxexample.cz",
                 "portal.example.cz.evil.cz", "Portal_x.example.cz", "a" * 64 + ".example.cz"):
        assert not re.match(pattern, host), host


def test_site_add_no_subdomains():
    out = vhost_of(ok("haic-web", "site-add", "example.cz", "8.4", "--no-subdomains"))
    assert "haic_sub" not in out and "# Subdomains" not in out
    assert "root /srv/www/example.cz/web/www/public;" in out


def test_pool_exports_private_dir():
    out = ok("haic-web", "site-add", "example.cz", "8.4")
    assert "env[HAIC_PRIVATE] = /srv/www/example.cz/private" in out


@pytest.mark.parametrize(
    "args",
    [
        ("site-add", "example.cz"),
        ("site-add", "example.cz", "8"),
        ("site-add", "example.cz", "8.4.1"),
        ("site-add", "example.cz", "latest"),
        ("site-add", "example", "8.4"),
        ("site-add", "../etc", "8.4"),
        ("site-add", "ex_ample.cz", "8.4"),
        ("site-add", "example.cz", "8.4", "--cert"),
        ("site-add", "example.cz", "8.4", "--cert", "../x"),
        ("site-add", "example.cz", "8.4", "bad host"),
        ("site-add", "example.cz", "8.4", "example.cz"),
        ("site-add", "example.cz", "8.4", "a.*.example.cz"),
        ("site-add", "example.cz", "8.4", "example.cz;"),
        ("site-add", "example.cz", "8.4", *[f"a{i}.example.cz" for i in range(21)]),
        ("site-add", "example.cz", "8.4", "--memory", "16"),
        ("site-add", "example.cz", "8.4", "--memory", "9999"),
        ("site-add", "example.cz", "8.4", "--workers", "0"),
        ("site-add", "example.cz", "8.4", "--upload", "1G"),
        ("site-add", "example.cz", "8.4", "--upload"),
        ("site-add", "example.cz", "8.4", "*.example.cz"),          # shadows the subdomains
        ("site-add", "example.cz", "8.4", "--subdomains"),
        ("site-subdomains", "example.cz"),
        ("site-subdomains", "example.cz", "yes"),
        ("site-subdomains", "example.cz", "on", "x"),
        ("site-subdomains", "../etc", "on"),
        ("site-php", "example.cz"),
        ("site-php", "example.cz", "memory"),
        ("site-php", "example.cz", "memory=abc"),
        ("site-php", "example.cz", "memory=8192"),
        ("site-php", "example.cz", "timeout=30"),
        ("site-php", "example.cz", "workers=-1"),
        ("site-php", "example.cz", "version=8"),
        ("site-php", "example.cz", "version=latest"),
        ("site-php", "example.cz", "version=8.4;id"),
        ("site-purge",),
        ("site-purge", "../etc"),
        ("site-purge", "example.cz", "x"),
        ("site-leftovers", "x"),
        ("site-tls", "example.cz"),
        ("site-tls", "example.cz", "../x"),
        ("site-del",),
        ("site-del", "example.cz", "--purge"),
        ("site-show", "/etc/passwd"),
        ("site-list", "x"),
        ("setup", "x"),
        ("exec", "id"),
        (),
    ],
)
def test_web_rejects(args):
    res = run("haic-web", *args)
    assert res.returncode == 2, (args, res.stdout, res.stderr)
    assert res.stderr


@pytest.mark.parametrize("src", ["site-php:../../etc", "site-php:example", "site-php:a/b.cz"])
def test_logs_rejects_site_source(src):
    res = run("haic-logs", src)
    assert res.returncode == 2, res.stderr


# ---------------------------------------------------------------- haic-web SFTP

ED25519 = "AAAAC3NzaC1lZDI1NTE5AAAAINfPB4QKQetI4UueioDKJFVTIHOHyActoZkNc/DKHuK6"


def test_sftp_setup_dropin():
    out = ok("haic-web", "sftp-setup")
    assert "Match Group haic-sftp" in out
    assert "ChrootDirectory %h" in out
    assert "ForceCommand internal-sftp -d /web -u 0027" in out
    assert "AuthorizedKeysFile /etc/ssh/haic-sftp-keys/%u" in out
    assert "PasswordAuthentication no" in out
    assert out.rstrip().endswith("Match all")


def test_sftp_dropin_tunnel_block_comes_first():
    out = ok("haic-web", "sftp-setup")
    tunnel = out.index("Match Group haic-dbtunnel")
    sftp = out.index("Match Group haic-sftp")
    assert tunnel < sftp            # sshd uses the first value per keyword
    block = out[tunnel:sftp]
    assert "AllowTcpForwarding local" in block
    assert "PermitOpen 127.0.0.1:3306 localhost:3306" in block
    assert "PermitListen none" in block
    assert "AllowTcpForwarding no" in out[sftp:]


def test_sftp_key_add_dry_run():
    out = ok("haic-web", "sftp-key-add", "example.cz", "ssh-ed25519", ED25519, "dev@laptop")
    lines = out.splitlines()
    assert lines[0] == f"ssh-ed25519 {ED25519} dev@laptop"
    assert "SHA256:" in lines[1] and "(ED25519)" in lines[1]


@pytest.mark.parametrize(
    "args",
    [
        ("sftp-key-add", "example.cz", "ssh-dss", ED25519),
        ("sftp-key-add", "example.cz", "ssh-ed25519", "notbase64!"),
        ("sftp-key-add", "example.cz", "ssh-ed25519", "AAAA"),
        ("sftp-key-add", "example.cz", "ssh-ed25519", ED25519, 'x" command="id'),
        ("sftp-key-add", "example.cz", "ssh-ed25519", ED25519, "a b"),
        ("sftp-key-add", "example.cz", "ssh-rsa", ED25519),   # type does not match the key
        ("sftp-key-add", "example.cz", "ssh-ed25519"),
        ("sftp-key-add", "../x", "ssh-ed25519", ED25519),
        ("sftp-key-add", "example.cz", "command=\"id\" ssh-ed25519", ED25519),
        ("sftp-key-del", "example.cz", "MD5:aa:bb"),
        ("sftp-key-del", "example.cz"),
        ("sftp-key-list",),
        ("sftp-setup", "x"),
        ("sftp-db-tunnel", "example.cz"),
        ("sftp-db-tunnel", "example.cz", "yes"),
        ("sftp-db-tunnel", "../x", "on"),
        ("sftp-db-tunnel", "example.cz", "on", "x"),
    ],
)
def test_sftp_rejects(args):
    res = run("haic-web", *args)
    assert res.returncode == 2, (args, res.stdout, res.stderr)
    assert res.stderr


# ---------------------------------------------------------------- proxy sites

def test_proxy_https_allowlist():
    out = ok("haic-web", "proxy-set", "Backup.Example.CZ", "127.0.0.1:8000", "--cert", "example.cz",
             "--allow", "194.182.78.139", "--allow", "2001:DB8::/32", "--max-body", "0", "--timeout", "600")
    assert out.count("server_name backup.example.cz;") == 2 and "return 301 https://" in out
    https = out.split("listen 443", 1)[1]
    assert "proxy_pass http://127.0.0.1:8000;" in https and "client_max_body_size 0;" in https
    assert "proxy_read_timeout 600s;" in https and "proxy_request_buffering off;" in https
    allows = [l.strip() for l in https.splitlines() if l.strip().startswith(("allow", "deny"))]
    assert allows == ["allow 127.0.0.1;", "allow ::1;", "allow 194.182.78.139;", "allow 2001:db8::/32;", "deny all;"]
    assert 'Strict-Transport-Security "max-age=15552000"' in https


def test_proxy_http2_by_default_http1_on_request():
    # systemd-journal-upload aborts over HTTP/2 ("Buffer space is too small
    # to write entry"), so the log ingest proxy must be able to refuse it
    default = ok("haic-web", "proxy-set", "logs.example.cz", "127.0.0.1:9428", "--cert", "example.cz")
    assert "http2 on;" in default.split("listen 443", 1)[1]
    h1 = ok("haic-web", "proxy-set", "logs.example.cz", "127.0.0.1:9428", "--cert", "example.cz", "--http1")
    https = h1.split("listen 443", 1)[1]
    assert "http2" not in https.replace("HTTP/2", "")        # only the comment mentions it
    assert "# HTTP/1.1 only (--http1)" in https


def test_proxy_http_open_defaults():
    out = ok("haic-web", "proxy-set", "grafana.example.cz", "[::1]:3000/grafana/")
    assert "listen 443" not in out and "deny all" not in out and "Strict-Transport" not in out
    assert "proxy_pass http://[::1]:3000/grafana/;" in out and "client_max_body_size 64m;" in out
    assert "proxy_set_header Upgrade $http_upgrade;" in out          # WebSockets (Grafana live)


@pytest.mark.parametrize(
    "args",
    [
        ("proxy-set", "backup.example.cz"),
        ("proxy-set", "backup.example.cz", "8000"),
        ("proxy-set", "backup.example.cz", "example.org:8000"),           # not local / private
        ("proxy-set", "backup.example.cz", "8.8.8.8:53"),
        ("proxy-set", "backup.example.cz", "127.0.0.1:99999"),
        ("proxy-set", "backup.example.cz", "127.0.0.1:8000;"),
        ("proxy-set", "backup.example.cz", "127.0.0.1:8000/a b"),
        ("proxy-set", "backup.example.cz", "127.0.0.1:8000", "--allow", "999.1.1.1"),
        ("proxy-set", "backup.example.cz", "127.0.0.1:8000", "--allow", "10.0.0.0/33"),
        ("proxy-set", "backup.example.cz", "127.0.0.1:8000", "--allow", "any"),
        ("proxy-set", "backup.example.cz", "127.0.0.1:8000", "--max-body", "-1"),
        ("proxy-set", "backup.example.cz", "127.0.0.1:8000", "--timeout", "0"),
        ("proxy-set", "backup.example.cz", "127.0.0.1:8000", "--cert", "../x"),
        ("proxy-set", "backup.example.cz", "127.0.0.1:8000", "--root", "/"),
        ("proxy-set", "../etc", "127.0.0.1:8000"),
        ("proxy-list", "x"),
        ("proxy-del",),
        ("proxy-del", "a b"),
    ],
)
def test_proxy_rejects(args):
    res = run("haic-web", *args)
    assert res.returncode == 2, (args, res.stdout, res.stderr)


def test_nginx_logs_to_journal_only_while_shipped():
    env = {**os.environ, "HAIC_WEB_DRY_RUN": "1"}
    off = subprocess.run([str(SBIN / "haic-web"), "site-add", "example.cz", "8.4"], capture_output=True, text=True, env=env).stdout
    on = subprocess.run([str(SBIN / "haic-web"), "site-add", "example.cz", "8.4"], capture_output=True, text=True,
                        env={**env, "HAIC_WEB_TEST_JOURNAL": "1"}).stdout
    assert "syslog:" not in off
    assert on.count("access_log syslog:server=unix:/dev/log,tag=nginx,nohostname haic;") == 2       # main + subdomains
    assert on.count("error_log syslog:server=unix:/dev/log,tag=nginx,nohostname warn;") == 2
    assert on.count("access_log /var/log/nginx/example.cz.access.log haic;") == 2                   # files stay
    proxy = subprocess.run([str(SBIN / "haic-web"), "proxy-set", "g.example.cz", "127.0.0.1:3000"],
                           capture_output=True, text=True, env={**env, "HAIC_WEB_TEST_JOURNAL": "1"}).stdout
    assert "access_log syslog:server=unix:/dev/log,tag=nginx,nohostname haic;" in proxy


def test_php_location_is_rate_limited():
    out = ok("haic-web", "site-add", "example.cz", "8.4")
    php = out.split("location ~ \\.php$ {", 1)[1].split("}", 1)[0]
    assert "limit_req zone=haic_php burst=40 nodelay;" in php


def test_global_conf_defines_the_rate_limit_zone():
    src = (SBIN / "haic-web").read_text()
    assert "limit_req_zone $binary_remote_addr zone=haic_php:10m rate=10r/s;" in src
    assert "limit_req_status 429;" in src


def test_pool_session_defaults():
    http = ok("haic-web", "site-add", "example.cz", "8.4").split("### pool", 1)[1].split("###", 1)[0]
    for line in ("php_value[session.use_strict_mode] = 1", "php_value[session.cookie_httponly] = 1",
                 "php_value[session.cookie_samesite] = Lax"):
        assert line in http
    assert "cookie_secure" not in http                       # plain HTTP site: the cookie would never be sent
    https = ok("haic-web", "site-add", "example.cz", "8.4", "--cert", "example.cz").split("### pool", 1)[1]
    assert "php_value[session.cookie_secure] = 1" in https.split("###", 1)[0]
