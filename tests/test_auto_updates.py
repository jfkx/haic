"""haic-pkg auto-updates: rendered apt configuration and timers (HAIC_PKG_DRY_RUN)."""

import os
import subprocess
from pathlib import Path

PKG = Path(__file__).resolve().parents[1] / "server" / "sbin" / "haic-pkg"


def dry(*args):
    res = subprocess.run([str(PKG), *args], capture_output=True, text=True,
                         env={**os.environ, "HAIC_PKG_DRY_RUN": "1"})
    assert res.returncode == 0, res.stderr
    return res.stdout


def test_on_security_only_without_docker():
    out = dry("auto-updates", "on")
    conf = out.split("### apt-daily-upgrade", 1)[0]
    assert 'APT::Periodic::Unattended-Upgrade "1";' in conf
    assert "#clear Unattended-Upgrade::Origins-Pattern;" in conf
    origins = conf.split("Origins-Pattern {", 1)[1].split("};", 1)[0]
    assert origins.strip() == '"origin=Debian,codename=${distro_codename}-security,label=Debian-Security";'
    for p in ('"docker";', '"containerd";', '"runc";'):
        assert p in conf
    assert 'Unattended-Upgrade::Automatic-Reboot "false";' in conf


def test_timer_and_lists_an_hour_before():
    out = dry("auto-updates", "on", "00:15")
    upgrade = out.split("### apt-daily-upgrade.timer.d/haic.conf", 1)[1].split("###", 1)[0]
    lists = out.split("### apt-daily.timer.d/haic.conf", 1)[1]
    assert "OnCalendar=\nOnCalendar=*-*-* 00:15:00" in upgrade
    assert "OnCalendar=*-*-* 23:15:00" in lists


def test_needrestart_only_lists():
    out = dry("auto-updates", "on")
    nr = out.split("### /etc/needrestart/conf.d/50-haic.conf", 1)[1].split("###", 1)[0]
    assert "$nrconf{restart} = 'l';" in nr


def test_off_disables_periodic_runs():
    out = dry("auto-updates", "off")
    assert 'APT::Periodic::Unattended-Upgrade "0";' in out
    assert "timer.d" not in out
