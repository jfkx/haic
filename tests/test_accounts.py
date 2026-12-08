"""Tests of the account flow (accounts.py) against a simulated server."""

import asyncio

import pytest

from haic import accounts, inventory, remote

INV = """
dns:
  nameservers: [ns1.example.net, ns2.example.org]
  contact: hostmaster@example.net
servers:
  web1:
    host: web1.example.net
    address: 192.0.2.10
    roles: [web, php, db, dns-primary, acme]
"""


class FakeServer:
    """Answers haic helper calls like the real helpers (only what accounts uses)."""

    def __init__(self, delegated=True, secondaries=("198.51.100.53",)):
        self.firewall = set()
        self.zones = {}            # zone -> list of records
        self.delegated = delegated
        self.secondaries = list(secondaries)
        self.certs = {}
        self.sites = {}            # site -> cert
        self.dbs = {}              # name -> site
        self.keys = {}
        self.calls = []

    async def __call__(self, server, helper, *args, timeout=60):
        self.calls.append((helper, *args))
        out = self.handle(helper, list(args))
        if isinstance(out, tuple):
            return remote.Result(rc=out[0], stdout="", stderr=out[1])
        return remote.Result(rc=0, stdout=out, stderr="")

    def writes(self):
        reads = {"status", "zone-list", "secondary-list", "secondary-status", "zone-delegation", "show",
                 "site-list", "list", "sftp-key-list"}
        return [c for c in self.calls if c[1] not in reads]

    def handle(self, helper, a):
        if helper == "haic-firewall":
            if a[0] == "status":
                return "".join(f"[ 1] x ALLOW IN Anywhere # haic:{s}:any\n" for s in self.firewall)
            self.firewall.add(a[1])
            return "ok"
        if helper == "haic-dns":
            cmd = a[0]
            if cmd == "zone-list":
                return "".join(f"{z} 2026120301\n" for z in self.zones)
            if cmd == "zone-add":
                self.zones[a[1]] = [("@", "NS", a[2])]
                return f"zone {a[1]} added\n"
            if cmd == "record-add":
                self.zones[a[1]].append((a[2], a[3], " ".join(a[5:])))
                return ""
            if cmd == "zone-del":
                del self.zones[a[1]]
                return f"zone {a[1]} removed, data archived\n"
            if cmd == "secondary-list":
                return "".join(s + "\n" for s in self.secondaries)
            if cmd == "secondary-status":
                rows = ["secondary zone primary secondary state"]
                rows += [f"{s} {z} 1 1 ok" for s in self.secondaries for z in ["catalog.haic", *self.zones]]
                return "\n".join(rows) + "\n"
            if cmd == "zone-delegation":
                ns = "ns1.example.net. ns2.example.org."
                pub = ns if self.delegated else "old.example.com."
                return f"zone_ns={ns}\npublic_ns.1.1.1.1={pub}\ndelegated={'yes' if self.delegated else 'mismatch'}\n"
        if helper == "haic-cert":
            if a[0] == "show":
                if a[1] not in self.certs:
                    return "exists=no\n"
                return f"exists=yes\ndomains={self.certs[a[1]]}\nnot_after=2027-03-01T00:00:00Z\ndays_left=89\nstaging=no\n"
            if a[0] == "issue":
                self.certs[a[1]] = " ".join(sorted(a[3:]))
                return "issued\n"
            if a[0] == "delete":
                del self.certs[a[1]]
                return ""
        if helper == "haic-web":
            if a[0] == "site-list":
                return "".join(f"{s} php=8.4 memory=256M upload=64M workers=10 cert={c} aliases=www.{s}\n"
                               for s, c in self.sites.items())
            if a[0] == "site-add":
                self.sites[a[1]] = a[a.index("--cert") + 1] if "--cert" in a else ""
                return "site added\n"
            if a[0] == "site-tls":
                self.sites[a[1]] = a[2]
                return ""
            if a[0] == "site-del":
                del self.sites[a[1]]
                return ""
            if a[0] == "sftp-key-add":
                self.keys[a[1]] = a[3]
                return "key added\nsftp: user w1234abcd, chroot /srv/www/x, start directory /public\n"
            if a[0] == "sftp-db-tunnel":
                return "tunnel on\n"
            if a[0] == "sftp-key-list":
                return "sftp user: w1234abcd\n"
        if helper == "haic-db":
            if a[0] == "list":
                rows = ["database site size_mb state"] + [f"{n} {s} 0.00 managed" for n, s in self.dbs.items()]
                return "\n".join(rows) + "\n"
            if a[0] == "add":
                self.dbs[a[2]] = a[1]
                return "created\n"
            if a[0] == "del":
                del self.dbs[a[1]]
                return f"database {a[1]} dropped; backup: /var/backups/haic/db/{a[1]}.sql.gz\n"
        return (2, f"unexpected call {helper} {a}")


def topo(domain="example.cz", database=False):
    return accounts.resolve(inventory.parse(INV), domain, php="8.4", database=database)


def run(coro):
    return asyncio.run(coro)


def statuses(steps):
    return {s.name: s.status for s in steps}


def test_create_full_account():
    srv = FakeServer()
    steps = run(accounts.create(srv, topo(database=True), database="example_cz", sftp_key="ssh-ed25519 AAAA key",
                                db_tunnel=True))
    st = statuses(steps)
    assert st == {"firewall": "done", "zone": "done", "secondaries": "ok", "delegation": "ok",
                  "certificate": "done", "site": "done", "database": "done", "sftp": "done", "db_tunnel": "done"}
    assert srv.firewall == {"dns", "http", "https"}
    recs = srv.zones["example.cz"]
    assert ("@", "NS", "ns2.example.org") in recs
    assert ("@", "A", "192.0.2.10") in recs and ("www", "A", "192.0.2.10") in recs
    assert ("*", "A", "192.0.2.10") in recs                   # self-service subdomains
    assert ("@", "CAA", "0 issue letsencrypt.org") in recs
    assert srv.certs["example.cz"] == "*.example.cz example.cz"
    assert srv.sites["example.cz"] == "example.cz"           # HTTPS right away
    assert srv.dbs == {"example_cz": "example.cz"}
    # certificate before the site, zone before the certificate
    order = [c[0] + " " + c[1] for c in srv.writes()]
    assert order.index("haic-dns zone-add") < order.index("haic-cert issue") < order.index("haic-web site-add")


def test_rerun_is_idempotent():
    srv = FakeServer()
    run(accounts.create(srv, topo(database=True), database="example_cz"))
    srv.calls.clear()
    steps = run(accounts.create(srv, topo(database=True), database="example_cz"))
    assert {s.status for s in steps} == {"skipped", "ok", "not requested"}, steps
    assert statuses(steps)["sftp"] == "not requested"
    assert srv.writes() == []


def test_not_delegated_gives_http_site_then_resumes():
    srv = FakeServer(delegated=False)
    steps = run(accounts.create(srv, topo()))
    st = statuses(steps)
    assert st["delegation"] == "warning" and st["certificate"] == "skipped" and st["site"] == "done"
    assert srv.sites["example.cz"] == "" and not srv.certs
    srv.delegated = True                                       # registrar updated
    steps = run(accounts.create(srv, topo()))
    st = statuses(steps)
    assert st["zone"] == "skipped" and st["certificate"] == "done" and st["site"] == "done"
    assert srv.sites["example.cz"] == "example.cz"            # switched to HTTPS


def test_plan_changes_nothing():
    srv = FakeServer()
    steps = run(accounts.create(srv, topo(), execute=False))
    assert srv.writes() == []
    assert statuses(steps)["zone"] == "planned"
    assert not srv.zones and not srv.sites


def test_helper_failure_stops_with_hint():
    srv = FakeServer()
    orig = srv.handle
    srv.handle = lambda h, a: (1, "nginx -t failed") if a[:1] == ["site-add"] else orig(h, a)
    steps = run(accounts.create(srv, topo()))
    assert steps[-1].status == "failed" and "run account_create again" in steps[-1].detail
    assert "example.cz" in srv.zones and srv.certs                # nothing rolled back


def test_delete_order_and_keep_zone():
    srv = FakeServer()
    run(accounts.create(srv, topo(database=True), database="example_cz"))
    srv.calls.clear()
    steps = run(accounts.delete(srv, topo(), keep_zone=True))
    order = [c[0] + " " + c[1] for c in srv.writes()]
    assert order == ["haic-web site-del", "haic-db del", "haic-cert delete"]
    assert statuses(steps)["zone"] == "skipped" and "example.cz" in srv.zones
    run(accounts.delete(srv, topo()))
    assert not srv.zones


def test_status():
    srv = FakeServer()
    run(accounts.create(srv, topo(database=True), database="example_cz"))
    st = run(accounts.status(srv, topo()))
    assert st["zone"] is True and st["delegation"]["delegated"] == "yes"
    assert st["certificate"]["exists"] == "yes" and st["databases"] == ["example_cz"]
    assert st["secondaries"] == {"198.51.100.53": "ok"}


@pytest.mark.parametrize("domain, expected", [
    ("example.cz", "example_cz"), ("my-shop.example.com", "my_shop_example_com"),
    ("1password.cz", "d_1password_cz"), ("a" * 40 + ".cz", "a" * 32),
])
def test_db_name_for(domain, expected):
    assert accounts.db_name_for(domain) == expected


@pytest.mark.parametrize("inv, domain, msg", [
    (INV, "bad_domain", "invalid domain"),
    (INV.replace("dns-primary, acme", "acme"), "example.cz", "exactly one dns-primary"),
    (INV.replace("dns:\n  nameservers: [ns1.example.net, ns2.example.org]\n  contact: hostmaster@example.net\n", ""),
     "example.cz", "dns.nameservers"),
    (INV, "example.net", "inside example.net"),
])
def test_resolve_errors(inv, domain, msg):
    with pytest.raises(accounts.AccountError, match=msg):
        accounts.resolve(inventory.parse(inv), domain, php="8.4", database=False)


def test_resolve_db_requires_db_role():
    with pytest.raises(accounts.AccountError, match="no db role"):
        accounts.resolve(inventory.parse(INV.replace("db, ", "")), "example.cz", php="8.4", database=True)


def test_existing_site_with_other_php_version_warns():
    srv = FakeServer()
    run(accounts.create(srv, topo()))
    srv.calls.clear()
    steps = run(accounts.create(srv, topo(), php="8.3"))
    site = next(s for s in steps if s.name == "site")
    assert site.status == "warning" and "runs PHP 8.4, requested 8.3" in site.detail
    assert srv.writes() == []


SPLIT = """
dns:
  nameservers: [ns1.example.net, ns2.example.org]
  contact: hostmaster@example.net
servers:
  dns1:
    host: dns1.example.net
    address: 192.0.2.53
    roles: [dns-primary]
  web1:
    host: web1.example.net
    address: 192.0.2.10
    roles: [web, php, db, acme]
"""


def test_resolve_web_and_dns_primary_on_different_servers():
    t = accounts.resolve(inventory.parse(SPLIT), "example.cz", php="8.4", database=True)
    assert t.dns.name == "dns1" and t.web.name == "web1" and t.ipv4 == "192.0.2.10"


def test_resolve_web_without_acme_explains_cert_link():
    inv = SPLIT.replace("roles: [web, php, db, acme]", "roles: [web, php, db]")
    with pytest.raises(accounts.AccountError, match="cert_link web1 dns1"):
        accounts.resolve(inventory.parse(inv), "example.cz", php="8.4", database=False)


def test_split_account_issues_certificate_on_the_web_server():
    class Split:
        def __init__(self):
            self.dns, self.web = FakeServer(), FakeServer()

        async def __call__(self, server, helper, *args, timeout=60, input=None):
            target = self.web if (server.name == "web1" or helper in ("haic-web", "haic-db", "haic-cert")) else self.dns
            return await target(server, helper, *args, timeout=timeout)

    t = accounts.resolve(inventory.parse(SPLIT), "example.cz", php="8.4", database=False)
    srv = Split()
    steps = run(accounts.create(srv, t))
    assert {s.name: s.status for s in steps}["certificate"] == "done"
    assert "example.cz" in srv.web.certs and not srv.dns.certs
    assert "example.cz" in srv.dns.zones
