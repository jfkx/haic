"""Helpers call delv only with options delv (BIND 9.20) knows.

delv shares dig's +option syntax but not its options – e.g. it has no +time,
and an unknown option makes it exit before sending a query, which turned
the DNSSEC validation check into a false crit.
"""

import re
import shutil
import subprocess
from pathlib import Path

import pytest

SBIN = Path(__file__).resolve().parents[1] / "server" / "sbin"

# `delv -h` of bind9-dnsutils 9.20 (Debian 13)
DELV_OPTIONS = {
    "all", "class", "comments", "crypto", "dlv", "dnssec", "mtrace", "ns", "multiline", "qmin",
    "root", "rrcomments", "rtrace", "short", "split", "strace", "tcp", "ttl", "trust",
    "unknownformat", "vtrace", "yaml",
}


def delv_options():
    for f in SBIN.glob("haic-*"):
        for line in f.read_text().splitlines():
            if line.lstrip().startswith("#"):
                continue
            for call in re.findall(r"\bdelv\s+([^|)]*)", line):
                for opt in re.findall(r"(?<!\S)\+([a-z]+)", call):
                    yield f.name, opt.removeprefix("no") if opt.removeprefix("no") in DELV_OPTIONS else opt


def test_delv_is_called_with_known_options_only():
    used = list(delv_options())
    bad = [(f, o) for f, o in used if o not in DELV_OPTIONS]
    assert not bad, f"options delv does not support: {bad}"


@pytest.mark.skipif(shutil.which("delv") is None, reason="needs bind9-dnsutils")
def test_option_list_matches_installed_delv():
    help_text = subprocess.run(["delv", "-h"], capture_output=True, text=True).stderr
    assert "+time" not in help_text
    for opt in DELV_OPTIONS:
        assert f"+[no]{opt}" in help_text, opt


def test_the_old_bug_would_be_caught():
    assert "time" not in DELV_OPTIONS
