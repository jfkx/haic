"""Site lifecycle (pen test stage 5): site-del failure handling, site user ownership.

The real functions from haic-web run against a temporary tree; nginx,
PHP-FPM, systemctl, pkill and user lookups are stubs whose outcome each
test chooses.
"""

import subprocess
from pathlib import Path

import pytest

WEB = Path(__file__).resolve().parents[1] / "server" / "sbin" / "haic-web"
FUNCS = ["cmd_site_del", "sftp_disable", "end_sessions", "backup_file", "state_get", "waf_prune_global",
         "any_site_waf", "site_waf", "check_site_user"]

STUBS = r'''
die() { echo "die: $*" >&2; exit 2; }
fail() { echo "fail: $*" >&2; exit 1; }
norm_site() { REPLY=$1; }
require_tools() { :; }
lock() { :; }
log() { echo "$*" >> "$ROOT/calls"; }
nginx() { log "nginx $*"; [ "${NGINX_T:-ok}" = ok ]; }
php_fpm() { printf 'phpfpm_stub'; }
phpfpm_stub() { log "php-fpm $*"; [ "${PHPFPM_T:-ok}" = ok ]; }
systemctl() { log "systemctl $*"; case "$2" in nginx) [ "${RELOAD_NGINX:-ok}" = ok ] ;; php*) [ "${RELOAD_PHP:-ok}" = ok ] ;; esac; }
pkill() { log "pkill $*"; }
gpasswd() { log "gpasswd $*"; }
getent() {
    case "$1" in
        group) return 0 ;;
        passwd) [ -n "${PASSWD_ENTRY:-}" ] && echo "$PASSWD_ENTRY" ;;
    esac
}
id() { [ "$1" = -nG ] && echo "w1 haic-sftp"; }
'''


def run(root: Path, fn: str, *args, **env):
    body = subprocess.run(["sed", "-n", "".join(f"/^{f}() {{/,/^}}/p;" for f in FUNCS), str(WEB)],
                          capture_output=True, text=True).stdout
    for f in FUNCS:
        assert f"{f}() {{" in body, f
    script = f'''set -euo pipefail
ROOT="{root}"; dry_run=0
STATE_DIR=$ROOT/state; NGINX_AVAILABLE=$ROOT/avail; NGINX_ENABLED=$ROOT/enabled; PHP_ETC=$ROOT/php
SFTP_KEYS=$ROOT/keys; SFTP_GROUP=haic-sftp; TUNNEL_GROUP=haic-dbtunnel; LOGROTATE_DIR=$ROOT/logrotate
BACKUP_DIR=$ROOT/backup; NGINX_USER_CONF=$ROOT/userconf; CONF_STATE=$ROOT/confstate; SITES_ROOT=/srv/www
WAF_DIR=$ROOT/waf; WAF_HTTP=$ROOT/waf-http.conf
{STUBS}
{body}
{fn} "$@"
'''
    return subprocess.run(["bash", "-c", script, "x", *args], capture_output=True, text=True,
                          env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", **env})


@pytest.fixture
def site(tmp_path):
    for d in ("state", "avail", "enabled", "php/8.4/fpm/pool.d", "keys", "logrotate"):
        (tmp_path / d).mkdir(parents=True)
    (tmp_path / "state/a.cz.env").write_text("site=a.cz\nuser=w1\nphp=8.4\n")
    (tmp_path / "avail/haic-a.cz.conf").write_text("server {}\n")
    (tmp_path / "enabled/haic-a.cz.conf").symlink_to(tmp_path / "avail/haic-a.cz.conf")
    (tmp_path / "php/8.4/fpm/pool.d/haic-a.cz.conf").write_text("[a.cz]\n")
    (tmp_path / "keys/w1").write_text("ssh-ed25519 AAAA test\n")
    (tmp_path / "logrotate/haic-site-a.cz").write_text("x\n")
    return tmp_path


def present(root):
    return {
        "state": (root / "state/a.cz.env").exists(),
        "vhost": (root / "avail/haic-a.cz.conf").exists(),
        "link": (root / "enabled/haic-a.cz.conf").is_symlink(),
        "pool": (root / "php/8.4/fpm/pool.d/haic-a.cz.conf").exists(),
        "key": (root / "keys/w1").exists(),
    }


def calls(root):
    return (root / "calls").read_text() if (root / "calls").exists() else ""


def test_delete_success(site):
    res = run(site, "cmd_site_del", "a.cz")
    assert res.returncode == 0, res.stderr
    assert present(site) == {"state": False, "vhost": False, "link": False, "pool": False, "key": False}
    c = calls(site)
    assert "pkill -TERM -u w1 -f ^sshd" in c                     # open sessions ended
    assert "systemctl reload nginx" in c and "systemctl reload php8.4-fpm" in c
    assert not (site / "logrotate/haic-site-a.cz").exists()


def test_access_is_revoked_before_anything_else(site):
    run(site, "cmd_site_del", "a.cz")
    c = calls(site).splitlines()
    assert c.index("pkill -TERM -u w1 -f ^sshd") < next(i for i, l in enumerate(c) if l.startswith("nginx"))


@pytest.mark.parametrize("failing", [{"NGINX_T": "fail"}, {"PHPFPM_T": "fail"}])
def test_failed_check_restores_the_site_but_keeps_access_revoked(site, failing):
    res = run(site, "cmd_site_del", "a.cz", **failing)
    assert res.returncode == 1 and "configuration is restored" in res.stderr
    assert present(site) == {"state": True, "vhost": True, "link": True, "pool": True, "key": False}
    assert "systemctl reload" not in calls(site)                  # nothing reloaded


@pytest.mark.parametrize("failing, service", [({"RELOAD_PHP": "fail"}, "php8.4-fpm"), ({"RELOAD_NGINX": "fail"}, "nginx")])
def test_failed_reload_is_an_error_and_a_retry_finishes(site, failing, service):
    res = run(site, "cmd_site_del", "a.cz", **failing)
    assert res.returncode == 1 and f"reloading {service} failed" in res.stderr
    assert present(site) == {"state": True, "vhost": False, "link": False, "pool": False, "key": False}
    res = run(site, "cmd_site_del", "a.cz")                        # retry once the service is fixed
    assert res.returncode == 0, res.stderr
    assert not any(present(site).values())


@pytest.mark.parametrize("entry, ok", [
    ("", True),                                                                  # user does not exist yet
    ("w1:x:997:986:haic site a.cz:/srv/www/a.cz:/usr/sbin/nologin", True),       # haic's user of this site
    ("w1:x:997:986:haic site b.cz:/srv/www/b.cz:/usr/sbin/nologin", False),      # another site's user
    ("w1:x:997:986:haic site a.cz:/home/w1:/bin/bash", False),                   # right comment, foreign home
    ("w1:x:1000:1000:Some Person,,,:/home/w1:/bin/bash", False),                 # a foreign account
])
def test_site_user_ownership(site, entry, ok):
    (site / "state/a.cz.env").unlink()
    res = run(site, "check_site_user", "a.cz", "w1", PASSWD_ENTRY=entry)
    assert (res.returncode == 0) == ok, res.stderr
    if not ok:
        assert "refusing to share it" in res.stderr


def test_site_user_named_in_another_sites_state(site):
    (site / "state/b.cz.env").write_text("site=b.cz\nuser=w1\nphp=8.4\n")
    res = run(site, "check_site_user", "a.cz", "w1",
              PASSWD_ENTRY="w1:x:997:986:haic site a.cz:/srv/www/a.cz:/usr/sbin/nologin")
    assert res.returncode == 1 and "already belongs to site b.cz" in res.stderr


def test_ownership_checked_in_add_and_purge():
    src = WEB.read_text()
    add = src[src.index("cmd_site_add() {"):src.index("\n}\n", src.index("cmd_site_add() {"))]
    purge = src[src.index("cmd_site_purge() {"):src.index("\n}\n", src.index("cmd_site_purge() {"))]
    assert add.index('check_site_user "$site" "$user"') < add.index("useradd")
    assert purge.index('check_site_user "$site" "$user"') < purge.index("tar -czf")
    assert purge.index("end_sessions") < purge.index("pgrep")


def test_tls_default_server_drops_unknown_hosts():
    src = WEB.read_text()
    block = src[src.index("listen 443 ssl default_server;"):]
    block = block[:block.index("}")]
    assert "ssl_reject_handshake on;" in block and "return 444;" in block
