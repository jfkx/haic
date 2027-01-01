"""Tests of the haic-dns helper: input validation and dry run (HAIC_DNS_DRY_RUN=1).

The dry run prints the generated zone / nsupdate script without touching the
system; under sudo (uid 0) the variable is ignored.
"""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

DNS = Path(__file__).resolve().parents[1] / "server" / "sbin" / "haic-dns"


def run(*args: str, dry: bool = True) -> subprocess.CompletedProcess:
    env = {**os.environ, "HAIC_DNS_DRY_RUN": "1" if dry else "0"}
    return subprocess.run([str(DNS), *args], capture_output=True, text=True, env=env)


def update_line(*args: str) -> str:
    res = run(*args)
    assert res.returncode == 0, res.stderr
    lines = res.stdout.splitlines()
    assert lines[0] == "server 127.0.0.1"
    assert lines[-1] == "send"
    return lines[2]


@pytest.mark.parametrize(
    "args, expected",
    [
        (("www", "A", "300", "192.0.2.1"), "update add www.example.cz. 300 IN A 192.0.2.1"),
        (("@", "aaaa", "3600", "2001:DB8::1"), "update add example.cz. 3600 IN AAAA 2001:db8::1"),
        (("@", "MX", "3600", "10", "Mail.Example.net."), "update add example.cz. 3600 IN MX 10 mail.example.net."),
        (("_dmarc", "TXT", "3600", "v=DMARC1; p=none"), 'update add _dmarc.example.cz. 3600 IN TXT "v=DMARC1; p=none"'),
        (("_sip._tcp", "SRV", "600", "10", "5", "5060", "sip.example.net"),
         "update add _sip._tcp.example.cz. 600 IN SRV 10 5 5060 sip.example.net."),
        (("@", "CAA", "3600", "0", "issue", "letsencrypt.org"), 'update add example.cz. 3600 IN CAA 0 issue "letsencrypt.org"'),
        (("*.dev", "CNAME", "300", "www.example.cz"), "update add *.dev.example.cz. 300 IN CNAME www.example.cz."),
        (("www.example.cz.", "A", "300", "192.0.2.1"), "update add www.example.cz. 300 IN A 192.0.2.1"),
        (("example.cz.", "A", "300", "192.0.2.1"), "update add example.cz. 300 IN A 192.0.2.1"),
        (("www.example", "A", "300", "192.0.2.1"), "update add www.example.example.cz. 300 IN A 192.0.2.1"),
        (("@", "NS", "3600", "ns2.example.net"), "update add example.cz. 3600 IN NS ns2.example.net."),
        (("_acme-challenge", "TXT", "60", "abc"), 'update add _acme-challenge.example.cz. 60 IN TXT "abc"'),
    ],
)
def test_record_add(args, expected):
    assert update_line("record-add", "example.cz", *args) == expected


def test_long_txt_is_split():
    line = update_line("record-add", "example.cz", "@", "TXT", "300", "a" * 600)
    chunks = line.split(" IN TXT ", 1)[1].split(" ")
    assert [len(c) for c in chunks] == [257, 257, 92]  # 255 + quotes


def test_record_del():
    assert update_line("record-del", "example.cz", "www", "A") == "update delete www.example.cz. IN A"
    assert update_line("record-del", "example.cz", "www", "A", "192.0.2.1") == \
        "update delete www.example.cz. IN A 192.0.2.1"


def test_zone_add_outside_ns():
    res = run("zone-add", "Example.CZ.", "ns1.example.net", "hostmaster@example.net")
    assert res.returncode == 0, res.stderr
    out = res.stdout
    assert "@\tIN\tSOA\tns1.example.net. hostmaster.example.net. (" in out
    assert "@\tIN\tNS\tns1.example.net." in out
    assert 'zone "example.cz" {' in out
    assert "grant haic-acme name _acme-challenge.example.cz. TXT;" in out
    assert "allow-transfer { key haic-xfr; };" in out


def test_zone_add_inside_ns_with_glue():
    res = run("zone-add", "example.cz", "ns1.example.cz", "first.last@example.net",
              "192.0.2.53", "2001:db8::53")
    assert res.returncode == 0, res.stderr
    assert "first\\.last.example.net." in res.stdout
    assert "ns1\tIN\tA\t192.0.2.53" in res.stdout
    assert "ns1\tIN\tAAAA\t2001:db8::53" in res.stdout


@pytest.mark.skipif(shutil.which("named-checkzone") is None, reason="needs bind9-utils")
def test_generated_zone_passes_named_checkzone(tmp_path):
    res = run("zone-add", "example.cz", "ns1.example.cz", "hostmaster@example.cz", "192.0.2.53")
    zone = res.stdout.split("\n--- ")[0]
    (tmp_path / "z").write_text(zone + "\n")
    subprocess.run(["named-checkzone", "example.cz", str(tmp_path / "z")], check=True)


@pytest.mark.parametrize(
    "args",
    [
        ("zone-add", "example", "ns1.example.net", "h@example.net"),            # no TLD
        ("zone-add", "-example.cz", "ns1.example.net", "h@example.net"),
        ("zone-add", "ex_ample.cz", "ns1.example.net", "h@example.net"),
        ("zone-add", "example.cz;", "ns1.example.net", "h@example.net"),
        ("zone-add", "example.cz", "ns1 .example.net", "h@example.net"),
        ("zone-add", "example.cz", "ns1.example.net", "not-an-email"),
        ("zone-add", "example.cz", "ns1.example.net", "a\"b@example.net"),
        ("zone-add", "example.cz", "ns1.example.cz", "h@example.net"),           # in-zone NS without address
        ("zone-add", "example.cz", "ns1.example.net", "h@example.net", "192.0.2.1"),  # address for an out-of-zone NS
        ("zone-add", "example.cz", "ns1.example.cz", "h@example.net", "999.1.1.1"),
        ("zone-add", "example.cz"),
        ("record-add", "example.cz", "www", "A", "300", "192.0.2.256"),
        ("record-add", "example.cz", "www", "A", "300", "192.0.2.1", "extra"),
        ("record-add", "example.cz", "www", "AAAA", "300", "192.0.2.1"),
        ("record-add", "example.cz", "www", "A", "30", "192.0.2.1"),               # TTL < 60
        ("record-add", "example.cz", "www", "A", "1h", "192.0.2.1"),
        ("record-add", "example.cz", "www", "SOA", "300", "x"),
        ("record-add", "example.cz", "www", "PTR", "300", "x.example.cz"),
        ("record-add", "example.cz", "www", "TXT", "300", 'a"b'),
        ("record-add", "example.cz", "www", "TXT", "300", "a\\b"),
        ("record-add", "example.cz", "www", "TXT", "300", "a\nsend\nupdate delete example.cz."),
        ("record-add", "example.cz", "www", "TXT", "300", "x" * 2049),
        ("record-add", "example.cz", "www", "MX", "300", "70000", "mail.example.cz"),
        ("record-add", "example.cz", "www", "CAA", "300", "0", "foo", "x"),
        ("record-add", "example.cz", "www", "CAA", "300", "1", "issue", "x"),
        ("record-add", "example.cz", "www", "CNAME", "300", "bad host"),
        ("record-add", "example.cz", "w w", "A", "300", "192.0.2.1"),
        ("record-add", "example.cz", "www.other.cz.", "A", "300", "192.0.2.1"),  # outside the zone
        ("record-add", "example.cz", "a.*.b", "A", "300", "192.0.2.1"),
        ("record-add", "example.cz", "www", "A", "300"),
        ("record-del", "example.cz", "www", "SOA"),
        ("record-del", "example.cz", "www"),
        ("zone-show", "../etc/passwd"),
        ("zone-del", "example.cz", "extra"),
        ("setup", "x"),
        ("rndc", "stop"),
        (),
    ],
)
def test_rejects(args):
    res = run(*args)
    assert res.returncode == 2, (args, res.stdout, res.stderr)
    assert res.stderr


def test_secondary_add_renders_also_notify():
    res = run("secondary-add", "192.0.2.53")
    assert res.returncode == 0, res.stderr
    assert "also-notify { 192.0.2.53 key haic-xfr; };" in res.stdout
    assert "recursion no;" in res.stdout
    res = run("secondary-add", "2001:DB8::53")
    assert "also-notify { 2001:db8::53 key haic-xfr; };" in res.stdout


def test_options_without_secondaries_have_no_also_notify():
    res = run("secondary-del", "192.0.2.53")
    assert res.returncode == 0, res.stderr
    assert "also-notify" not in res.stdout


@pytest.mark.parametrize(
    "args",
    [
        ("secondary-add",),
        ("secondary-add", "ns2.example.cz"),
        ("secondary-add", "192.0.2.256"),
        ("secondary-add", "192.0.2.1;"),
        ("secondary-add", "192.0.2.1", "extra"),
        ("secondary-del", "not-an-ip"),
        ("secondary-list", "x"),
        ("secondary-status", "x"),
        ("zone-delegation",),
        ("zone-delegation", "../x"),
        ("zone-delegation", "example.cz", "x"),
    ],
)
def test_secondary_rejects(args):
    res = run(*args)
    assert res.returncode == 2, (args, res.stdout, res.stderr)


def test_dry_run_ignored_for_setup_and_zone_del():
    assert run("setup").returncode == 2
    assert run("zone-del", "example.cz").returncode == 2


def test_zone_add_signed_by_default():
    res = run("zone-add", "example.cz", "ns1.example.net", "h@example.net")
    assert res.returncode == 0, res.stderr
    conf = res.stdout.split("--- example.cz.conf", 1)[1]
    assert "dnssec-policy haic;" in conf and "inline-signing yes;" in conf
    assert 'key-directory "/var/lib/bind/haic/keys";' in conf
    assert conf.rstrip().endswith("};")


def test_zone_add_no_dnssec():
    res = run("zone-add", "example.cz", "ns1.example.net", "h@example.net", "--no-dnssec")
    assert res.returncode == 0, res.stderr
    assert "dnssec" not in res.stdout


def test_zone_add_glue_with_no_dnssec():
    res = run("zone-add", "example.cz", "ns1.example.cz", "h@example.net", "192.0.2.53", "--no-dnssec")
    assert res.returncode == 0, res.stderr
    assert "ns1\tIN\tA\t192.0.2.53" in res.stdout and "dnssec" not in res.stdout


@pytest.mark.parametrize(
    "args",
    [
        ("zone-dnssec", "example.cz"),
        ("zone-dnssec", "example.cz", "yes"),
        ("zone-dnssec", "example.cz", "on", "x"),
        ("zone-dnssec", "../x", "on"),
        ("zone-dnssec-status",),
        ("zone-dnssec-status", "example.cz", "x"),
        ("zone-dnssec-status", "a b"),
        ("dnssec-sync", "x"),
        ("acme-key-export",),
        ("acme-key-export", "age1short"),
        ("acme-key-export", "age1" + "q" * 58, "x"),
        ("zone-add", "example.cz", "ns1.example.net", "h@example.net", "--dnssec"),
        ("zone-add", "--no-dnssec"),
    ],
)
def test_dnssec_rejects(args):
    res = run(*args)
    assert res.returncode == 2, (args, res.stdout, res.stderr)


# ---------------------------------------------------------------- secondary with views

def test_secondary_setup_views():
    res = run("secondary-setup", "192.0.2.53", "--internal", "10.0.0.0/8", "--internal", "fd00::/8", "--port", "1053")
    assert res.returncode == 0, res.stderr
    opts, views = res.stdout.split("--- haic.conf\n", 1)
    assert "listen-on port 53 { any; };" in opts and "listen-on port 1053 { any; };" in opts
    assert "notify no;" in opts and "allow-new-zones yes;" in opts
    acl = views.split("acl haic-internal {", 1)[1].split("};", 1)[0]
    for n in ("127.0.0.0/8", "::1", "172.16.0.0/12", "10.0.0.0/8", "fd00::/8"):
        assert n in acl
    internal, external = views.split('view "external"', 1)
    assert "recursion yes;" in internal and "dnssec-validation auto;" in internal
    assert "allow-notify { 127.0.0.1; };" in internal
    assert 'include "/etc/bind/haic/zones.conf";' in internal
    assert "recursion no;" in external and "rate-limit" in external
    assert "also-notify { 127.0.0.1; };" in external and "notify explicit;" in external
    for v in (internal, external):
        assert "default-primaries { 192.0.2.53 key haic-xfr; }" in v
        assert 'zone "catalog.haic"' in v
        # the primary may query the catalog SOA (secondary-status), nobody else
        assert "allow-query { localhost; 192.0.2.53; };" in v
    assert "named.conf.default-zones" not in views              # gone in Debian 13


def test_single_label_zone_only_on_a_secondary():
    assert run("zone-add", "home", "host1.home", "h@example.net", "10.0.0.2").returncode == 2
    env = {**os.environ, "HAIC_DNS_DRY_RUN": "1", "HAIC_DNS_TEST_SECONDARY": "1"}
    res = subprocess.run([str(DNS), "zone-add", "home", "host1.home", "h@example.net", "10.0.0.2"],
                         capture_output=True, text=True, env=env)
    assert res.returncode == 0, res.stderr
    conf = res.stdout.split("--- home.conf", 1)[1]
    assert "allow-transfer { none; };" in conf and "haic-acme" not in conf and "dnssec" not in conf
    assert "host1\tIN\tA\t10.0.0.2" in res.stdout


@pytest.mark.parametrize(
    "args",
    [
        ("secondary-setup",),
        ("secondary-setup", "primary.example.net"),
        ("secondary-setup", "300.1.1.1"),
        ("secondary-setup", "192.0.2.53", "--internal"),
        ("secondary-setup", "192.0.2.53", "--internal", "10.0.0.0"),
        ("secondary-setup", "192.0.2.53", "--internal", "10.0.0.0/33"),
        ("secondary-setup", "192.0.2.53", "--internal", "999.0.0.0/8"),
        ("secondary-setup", "192.0.2.53", "--internal", "any"),
        ("secondary-setup", "192.0.2.53", "--port", "53"),
        ("secondary-setup", "192.0.2.53", "--port", "80"),
        ("secondary-setup", "192.0.2.53", "--port", "70000"),
        ("secondary-setup", "192.0.2.53", "--recursion", "yes"),
        ("xfr-key-export",),
        ("xfr-key-export", "age1short"),
        ("xfr-key-import", "x"),
    ],
)
def test_secondary_rejects_input(args):
    res = run(*args)
    assert res.returncode == 2, (args, res.stdout, res.stderr)
