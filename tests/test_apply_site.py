"""apply_site / site-waf / waf_prune_global under failure (pen test WAF review).

haic-web is sourced (it returns before running an action), paths point into
a temporary tree, and nginx, PHP-FPM, systemctl, install's ownership and the
ModSecurity check are stubs whose outcome each test sets.
"""

import subprocess
from pathlib import Path

import pytest

WEB = Path(__file__).resolve().parents[1] / "server" / "sbin" / "haic-web"

HARNESS = r'''
set -euo pipefail
. "$WEB"
STATE_DIR=$ROOT/state; NGINX_AVAILABLE=$ROOT/avail; NGINX_ENABLED=$ROOT/enabled; NGINX_GLOBAL=$ROOT/global.conf
WAF_DIR=$ROOT/waf; WAF_HTTP=$ROOT/conf.d/haic-waf.conf; WAF_LOG_DIR=$ROOT/waflog; LOGROTATE_DIR=$ROOT/logrotate
BACKUP_DIR=$ROOT/backup; SITES_ROOT=$ROOT/srv; NGINX_USER_CONF=$ROOT/userconf; CONF_STATE=$ROOT/confstate
PHP_ETC=$ROOT/php; PROXY_DIR=$ROOT/proxy; WAF_CACHE=$ROOT/wafcache
log() { echo "$*" >> "$ROOT/calls"; }
lock() { :; }
require_tools() { :; }
waf_available() { [ "${WAF_OK:-1}" = 1 ]; }
nginx() { log "nginx $*"; [ "${NGINX_T:-ok}" = ok ]; }
php_fpm() { printf 'phpfpm_stub'; }
phpfpm_stub() { log "php-fpm $*"; }
systemctl() {
    log "systemctl $*"
    # FAIL_RELOAD=<service>, FAIL_AT="<n> …": the n-th reload of it in this run fails
    local n; n=$(grep -c "^systemctl $1 $2\$" "$ROOT/calls")
    case " ${FAIL_RELOAD:-} " in *" $2 "*) case " ${FAIL_AT:-1} " in *" $n "*) return 1 ;; esac ;; esac
    true
}
logrotate() { :; }
install() {
    local a=()
    while [ $# -gt 0 ]; do case "$1" in -o|-g) shift 2 ;; *) a+=("$1"); shift ;; esac; done
    # FAIL_INSTALL=<substring of the target>: that write fails
    if [ -n "${FAIL_INSTALL:-}" ] && [[ ${a[-1]} == *"$FAIL_INSTALL"* ]]; then log "install failed ${a[-1]}"; return 1; fi
    command install "${a[@]}"
}
sed() {
    # FAIL_STATE_RECORD=1: recording the applied state (after the reloads) fails
    if [ -n "${FAIL_STATE_RECORD:-}" ] && [ "$2" = '/^php_applied=/d;/^waf_applied=/d' ]; then
        log "state record failed"; return 1
    fi
    command sed "$@"
}
cp() {
    # FAIL_RESTORE=<substring of the target>: copying a saved file back fails
    if [ -n "${FAIL_RESTORE:-}" ] && [[ ${*: -1} == *"$FAIL_RESTORE"* ]] && [[ ${*: -2:1} == *.old ]]; then
        log "restore failed ${*: -1}"; return 1
    fi
    command cp "$@"
}
'''


def sh(root: Path, code: str, **env):
    (root / "calls").unlink(missing_ok=True)                    # reload counts are per run
    script = HARNESS + code
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                          env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "WEB": str(WEB), "ROOT": str(root),
                               **{k: str(v) for k, v in env.items()}})


def add_site(root: Path, name: str, waf: str = "off", php: str = "8.4"):
    (root / "state" / f"{name}.env").write_text(
        f"site={name}\nuser=w{name[:1]}\nphp={php}\naliases=\ncert=\nlayout=web\nsubdomains=off\nwaf={waf}\n")


@pytest.fixture
def root(tmp_path):
    for d in ("state", "avail", "enabled", "waf", "conf.d", "logrotate", "backup", "php/8.4/fpm/pool.d", "userconf"):
        (tmp_path / d).mkdir(parents=True)
    (tmp_path / "global.conf").write_text("limit_req_zone $binary_remote_addr zone=haic_php:10m rate=10r/s;\n")
    return tmp_path


def apply(root, site, **env):
    # like every caller: inside a condition, where bash ignores set -e
    return sh(root, f'if apply_site {site}; then exit 0; else exit 1; fi', **env)


def vhost(root, site):
    return (root / "avail" / f"haic-{site}.conf").read_text()


def calls(root):
    return (root / "calls").read_text() if (root / "calls").exists() else ""


def snapshot(root):
    return {p.relative_to(root).as_posix(): p.read_text() for p in sorted(root.rglob("*"))
            if p.is_file() and p.parent.name not in ("backup",) and p.name != "calls"}


def test_detect_renders_and_reloads_nginx_only(root):
    add_site(root, "a.cz", waf="detect")
    res = apply(root, "a.cz")
    assert res.returncode == 0, res.stderr
    assert "modsecurity on;" in vhost(root, "a.cz")
    assert "SecRuleEngine DetectionOnly" in (root / "waf/site-a.cz.conf").read_text()
    assert (root / "conf.d/haic-waf.conf").exists()
    (root / "calls").unlink()
    (root / "state/a.cz.env").write_text((root / "state/a.cz.env").read_text().replace("waf=detect", "waf=block"))
    res = apply(root, "a.cz")                                   # WAF-only change: nginx only
    assert res.returncode == 0, res.stderr
    assert "systemctl reload nginx" in calls(root) and "php8.4-fpm" not in calls(root)


def test_missing_modsecurity_never_downgrades_a_protected_site(root):
    add_site(root, "a.cz", waf="block")
    assert apply(root, "a.cz").returncode == 0
    before = snapshot(root)
    res = apply(root, "a.cz", WAF_OK=0)                          # packages gone
    assert res.returncode == 1 and "ModSecurity" in res.stderr and "nothing changed" in res.stderr
    assert snapshot(root) == before                              # vhost, rules, state untouched
    assert "modsecurity on;" in vhost(root, "a.cz")


def test_off_works_without_modsecurity(root):
    add_site(root, "a.cz", waf="off")
    assert apply(root, "a.cz", WAF_OK=0).returncode == 0


def test_failed_nginx_check_restores_everything(root):
    add_site(root, "a.cz", waf="detect")
    assert apply(root, "a.cz").returncode == 0
    before = snapshot(root)
    (root / "state/a.cz.env").write_text((root / "state/a.cz.env").read_text().replace("waf=detect", "waf=block"))
    (root / "calls").unlink()
    res = apply(root, "a.cz", NGINX_T="fail")
    assert res.returncode == 1
    after = snapshot(root)
    after["state/a.cz.env"] = before["state/a.cz.env"]          # the caller restores the state file
    assert after == before                                       # still DetectionOnly
    assert "systemctl reload" not in calls(root)


@pytest.mark.parametrize("service", ["nginx", "php8.4-fpm"])
def test_failed_reload_restores_and_reloads_the_previous_config(root, service):
    add_site(root, "a.cz", waf="detect")
    assert apply(root, "a.cz").returncode == 0
    before = snapshot(root)
    st = (root / "state/a.cz.env").read_text().replace("waf=detect", "waf=block")
    (root / "state/a.cz.env").write_text(st + "php_memory=512\n")     # pool and vhost change
    (root / "calls").unlink()
    res = apply(root, "a.cz", FAIL_RELOAD=service)
    assert res.returncode == 1 and f"reloading {service} failed" in res.stderr
    assert "previous configuration is restored and active again" in res.stderr
    after = snapshot(root)
    after["state/a.cz.env"] = before["state/a.cz.env"]
    assert after == before
    assert calls(root).count(f"systemctl reload {service}") == 2      # failed, then recovery


def test_failed_recovery_is_reported_and_the_snapshot_kept(root):
    add_site(root, "a.cz", waf="detect")
    assert apply(root, "a.cz").returncode == 0
    (root / "state/a.cz.env").write_text((root / "state/a.cz.env").read_text().replace("waf=detect", "waf=block"))
    res = apply(root, "a.cz", FAIL_RELOAD="nginx", FAIL_AT="1 2")
    assert res.returncode == 1 and "CHECK nginx/PHP-FPM NOW" in res.stderr
    kept = list((root / "backup").glob("failed-apply-a.cz-*"))
    assert kept and (kept[0] / "waf.old").read_text().count("DetectionOnly") == 1


def test_changing_one_site_leaves_the_other_alone(root):
    add_site(root, "a.cz", waf="detect")
    add_site(root, "b.cz", waf="block")
    assert apply(root, "a.cz").returncode == 0 and apply(root, "b.cz").returncode == 0
    b_before = (vhost(root, "b.cz"), (root / "waf/site-b.cz.conf").read_text())
    res = sh(root, "cmd_site_waf a.cz off")
    assert res.returncode == 0, res.stderr
    assert (vhost(root, "b.cz"), (root / "waf/site-b.cz.conf").read_text()) == b_before
    assert (root / "conf.d/haic-waf.conf").exists()              # b still needs the rules
    assert not (root / "waf/site-a.cz.conf").exists() and "modsecurity" not in vhost(root, "a.cz")


def test_last_site_off_unloads_the_rules_or_reports(root):
    add_site(root, "a.cz", waf="detect")
    assert apply(root, "a.cz").returncode == 0
    # reload 1 = the site's apply (ok), 2 = unloading the rules (fails), 3 = putting them back (ok)
    res = sh(root, "cmd_site_waf a.cz off", FAIL_RELOAD="nginx", FAIL_AT="2")
    assert res.returncode == 1 and "stay loaded" in res.stderr and "could not be unloaded" in res.stderr
    assert (root / "conf.d/haic-waf.conf").exists()              # put back
    assert "waf=off" in (root / "state/a.cz.env").read_text()   # the site itself is off
    res = sh(root, "waf_prune_global", FAIL_RELOAD="nginx", FAIL_AT="1 2")
    assert res.returncode == 1 and "CHECK nginx NOW" in res.stderr
    res = sh(root, "waf_prune_global")                           # the next attempt unloads them
    assert res.returncode == 0 and not (root / "conf.d/haic-waf.conf").exists()


def test_same_mode_again_repairs_drift(root):
    add_site(root, "a.cz", waf="block")
    assert apply(root, "a.cz").returncode == 0
    v = root / "avail/haic-a.cz.conf"
    v.write_text("\n".join(l for l in v.read_text().splitlines() if "modsecurity" not in l))   # drift
    res = sh(root, "cmd_site_waf a.cz block")
    assert res.returncode == 0 and "applying it again" in res.stdout
    assert "modsecurity on;" in vhost(root, "a.cz")


def test_sourcing_runs_no_action(root):
    res = sh(root, "echo sourced-ok")
    assert res.returncode == 0 and res.stdout.strip() == "sourced-ok"


def engine(root, site="a.cz"):
    f = root / "waf" / f"site-{site}.conf"
    return next((l.split()[1] for l in f.read_text().splitlines() if l.startswith("SecRuleEngine")), None) \
        if f.exists() else None


def test_failed_rule_write_aborts_before_any_reload(root):
    add_site(root, "a.cz", waf="detect")
    assert apply(root, "a.cz").returncode == 0
    res = sh(root, "cmd_site_waf a.cz block", FAIL_INSTALL="site-a.cz.conf")
    assert res.returncode == 1 and "writing the new configuration failed" in res.stderr
    assert "waf=detect" in (root / "state/a.cz.env").read_text()          # saved mode unchanged
    assert engine(root) == "DetectionOnly"                                  # generated mode unchanged
    assert "systemctl reload" not in calls(root) and "nginx -t" not in calls(root)


def test_failed_restore_is_never_reported_as_active(root):
    add_site(root, "a.cz", waf="detect")
    assert apply(root, "a.cz").returncode == 0
    res = sh(root, "cmd_site_waf a.cz block", FAIL_RELOAD="nginx", FAIL_AT="1", FAIL_RESTORE="site-a.cz.conf")
    assert res.returncode == 1
    assert "RESTORING the previous files FAILED" in res.stderr and "active again" not in res.stderr
    kept = list((root / "backup").glob("failed-apply-a.cz-*"))
    assert kept and "DetectionOnly" in (kept[0] / "waf.old").read_text()  # the snapshot survives
    assert "waf=detect" in (root / "state/a.cz.env").read_text()
    assert calls(root).count("systemctl reload nginx") == 1                 # no reload of a mixed state


def test_old_php_version_cleanup_is_part_of_the_transaction(root):
    (root / "php/8.3/fpm/pool.d").mkdir(parents=True)
    add_site(root, "a.cz", waf="off", php="8.3")
    assert apply(root, "a.cz").returncode == 0
    old_pool = root / "php/8.3/fpm/pool.d/haic-a.cz.conf"
    new_pool = root / "php/8.4/fpm/pool.d/haic-a.cz.conf"
    assert old_pool.exists() and "php_applied=8.3" in (root / "state/a.cz.env").read_text()
    st = (root / "state/a.cz.env").read_text().replace("php=8.3", "php=8.4")
    (root / "state/a.cz.env").write_text(st)
    res = apply(root, "a.cz", FAIL_RELOAD="php8.3-fpm", FAIL_AT="1")
    assert res.returncode == 1 and "reloading php8.3-fpm failed" in res.stderr
    assert old_pool.exists() and not new_pool.exists()                      # rolled back
    assert "php_applied=8.3" in (root / "state/a.cz.env").read_text()
    assert calls(root).count("systemctl reload php8.3-fpm") == 2            # failed, then recovery
    res = apply(root, "a.cz")                                                # retry succeeds
    assert res.returncode == 0 and new_pool.exists() and not old_pool.exists()
    assert "php_applied=8.4" in (root / "state/a.cz.env").read_text()


def test_applied_mode_is_recorded_only_after_success(root):
    add_site(root, "a.cz", waf="detect")
    assert apply(root, "a.cz").returncode == 0
    assert "waf_applied=detect" in (root / "state/a.cz.env").read_text()
    st = (root / "state/a.cz.env").read_text().replace("waf=detect", "waf=block")
    (root / "state/a.cz.env").write_text(st)
    assert apply(root, "a.cz", NGINX_T="fail").returncode == 1
    assert "waf_applied=detect" in (root / "state/a.cz.env").read_text()


def test_audit_log_is_not_world_readable():
    src = WEB.read_text()
    assert "SecAuditLogFileMode 0640" in src and 'chmod 640 "$WAF_LOG_DIR/audit.log"' in src


def test_failed_state_record_after_reload_rolls_back(root):
    add_site(root, "a.cz", waf="detect")
    assert apply(root, "a.cz").returncode == 0
    res = sh(root, "cmd_site_waf a.cz block", FAIL_STATE_RECORD=1)
    assert res.returncode == 1
    assert "recording the applied state failed – the previous configuration is restored and active again" in res.stderr
    assert "WAF of a.cz unchanged" in res.stderr                       # said only after the confirmed rollback
    assert "waf=detect" in (root / "state/a.cz.env").read_text()       # saved mode
    assert engine(root) == "DetectionOnly"                              # generated rules back
    c = calls(root)
    assert c.count("systemctl reload nginx") == 2                       # applied, then rolled back
    assert c.index("state record failed") < c.rindex("systemctl reload nginx")
    assert not list((root / "backup").glob("failed-apply-*"))          # confirmed: no snapshot needed


def test_failed_state_record_and_failed_rollback_is_never_unchanged(root):
    add_site(root, "a.cz", waf="detect")
    assert apply(root, "a.cz").returncode == 0
    # reload 1 = applying block (ok), state record fails, reload 2 = rollback (fails)
    res = sh(root, "cmd_site_waf a.cz block", FAIL_STATE_RECORD=1, FAIL_RELOAD="nginx", FAIL_AT="2")
    assert res.returncode == 1
    assert "CHECK nginx/PHP-FPM NOW" in res.stderr and "NOT CONFIRMED" in res.stderr
    assert "unchanged" not in res.stderr
    kept = list((root / "backup").glob("failed-apply-a.cz-*"))
    assert kept and "DetectionOnly" in (kept[0] / "waf.old").read_text()   # recovery record


def test_callers_say_unchanged_only_through_apply_failed():
    import re
    src = WEB.read_text()
    # no site caller prints its own "... of $site unchanged" any more
    assert not re.search(r'fail "[^"]*\$site unchanged', src)
    assert src.count("apply_failed \"$site\"") >= 5


def test_site_rules_inspect_bodies_up_to_the_nginx_limit(root):
    add_site(root, "a.cz", waf="detect")
    assert apply(root, "a.cz").returncode == 0
    rules = (root / "waf/site-a.cz.conf").read_text()
    limit = (64 + 8) * 1024 * 1024                     # default upload 64 MB + 8 MB, = client_max_body_size
    assert f"SecRequestBodyLimit {limit}" in rules and f"SecRequestBodyNoFilesLimit {limit}" in rules
    assert "client_max_body_size 72m;" in vhost(root, "a.cz")
    st = (root / "state/a.cz.env").read_text() + "php_upload=200\n"
    (root / "state/a.cz.env").write_text(st)
    assert apply(root, "a.cz").returncode == 0
    assert f"SecRequestBodyLimit {208 * 1024 * 1024}" in (root / "waf/site-a.cz.conf").read_text()
    assert (root / "wafcache/tmp").is_dir()


def test_report_covers_yesterday_and_today(root):
    sample = (Path(__file__).parent / "data" / "waf-audit.jsonl").read_text().splitlines(keepends=True)
    add_site(root, "example.cz", waf="detect")
    (root / "waflog").mkdir()
    (root / "waflog/audit.log.1").write_text("".join(sample[:2]))
    (root / "waflog/audit.log").write_text("".join(sample[2:]))
    res = sh(root, "cmd_site_waf_report example.cz")
    assert res.returncode == 0, res.stderr
    assert "matches=4" in res.stdout and "covers=yesterday and today" in res.stdout
