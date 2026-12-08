"""Hosting accounts: composite operations over the haic helpers.

An account is a domain with its DNS zone, Let's Encrypt certificate
(domain + wildcard), website and optionally a database and SFTP access.

create() is resumable instead of rolled back: every step first checks
whether it is already done and skips it, nothing is deleted on failure, and
a later run continues where the previous one stopped (e.g. once the domain is
delegated, the certificate is issued and the site switched to HTTPS).

Remote calls go through an injected `call(server, helper, *args, timeout=...)`
returning remote.Result, so the flow can be tested without servers.
"""

from __future__ import annotations

import asyncio
import re
import socket
from dataclasses import asdict, dataclass, field
from typing import Awaitable, Callable

from . import remote
from .inventory import Inventory, Server

Call = Callable[..., Awaitable[remote.Result]]

DOMAIN_RE = re.compile(r"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,63}|xn--[a-z0-9-]{1,59})$")
SECONDARY_WAIT = 120     # seconds to wait for secondaries to serve a new zone
SECONDARY_POLL = 5


class AccountError(ValueError):
    """The request cannot be carried out (topology, parameters)."""


class StepFailed(RuntimeError):
    pass


@dataclass
class Step:
    name: str
    status: str          # done | skipped | ok | planned | not requested | warning | failed
    detail: str = ""


@dataclass
class Topology:
    domain: str
    dns: Server
    web: Server
    nameservers: tuple[str, ...]
    contact: str
    ipv4: str
    ipv6: str = ""
    servers: dict = field(default_factory=dict)

    def describe(self) -> dict:
        return {
            "domain": self.domain,
            "dns_primary": self.dns.name,
            "web_php_db": self.web.name,
            "nameservers": list(self.nameservers),
            "contact": self.contact,
            "a": self.ipv4,
            "aaaa": self.ipv6 or None,
        }


def norm_domain(domain: str) -> str:
    d = domain.strip().lower().rstrip(".")
    if not DOMAIN_RE.match(d) or len(d) > 200:
        raise AccountError(f"invalid domain: {domain!r}")
    return d


def db_name_for(domain: str) -> str:
    """Database name derived from the domain: example.cz -> example_cz."""
    n = re.sub(r"[^a-z0-9]+", "_", domain.lower()).strip("_")
    if not n or not n[0].isalpha():
        n = "d_" + n
    return n[:32].rstrip("_")


def _resolve_ipv4(host: str) -> str:
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_INET)
    except OSError as e:
        raise AccountError(f"cannot resolve {host} – set 'address' for the server in the inventory") from e
    return infos[0][4][0]


def resolve(inv: Inventory, domain: str, *, php: str, database: bool, server: str | None = None) -> Topology:
    """Which servers serve the account. The web, php and db roles of an
    account are on one server (credentials and pools are local); the
    certificate is issued there too (nginx needs it locally) – the web
    server has the acme role, and if it is not the dns-primary its certbot
    sends the ACME updates to the primary (cert_link + cert_setup)."""
    domain = norm_domain(domain)
    primaries = inv.with_role("dns-primary")
    if len(primaries) != 1:
        raise AccountError(f"need exactly one dns-primary server, found {len(primaries)}")
    dns = primaries[0]
    if server:
        web = inv.get(server)
        if not web.has_role("web"):
            raise AccountError(f"server {web.name} has no web role")
    else:
        webs = inv.with_role("web")
        if len(webs) != 1:
            raise AccountError(f"{len(webs)} web servers – choose one with the server parameter")
        web = webs[0]
    if php != "none" and not web.has_role("php"):
        raise AccountError(f"web server {web.name} has no php role")
    if database and not web.has_role("db"):
        raise AccountError(f"web server {web.name} has no db role – the database must be on the site's server")
    if not web.has_role("acme"):
        raise AccountError(f"web server {web.name} has no acme role – certificates are issued where nginx runs"
                           + ("" if web.name == dns.name else
                              f" (on a server other than the dns-primary: cert_link {web.name} {dns.name}, "
                              f"then cert_setup with dns_primary={dns.name})"))

    ns = inv.dns.nameservers
    if not ns or not inv.dns.contact:
        raise AccountError("set dns.nameservers and dns.contact in the instance inventory")
    for n in ns:
        if n == domain or n.endswith("." + domain):
            raise AccountError(f"nameserver {n} lies inside {domain} – glue records are not supported here")
    ipv4 = web.address or _resolve_ipv4(web.host)
    return Topology(domain=domain, dns=dns, web=web, nameservers=ns, contact=inv.dns.contact,
                    ipv4=ipv4, ipv6=web.address6)


def _kv(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        k, sep, v = line.partition("=")
        if sep:
            out[k.strip()] = v.strip()
    return out


class _Runner:
    def __init__(self, call: Call, execute: bool):
        self.call = call
        self.execute = execute
        self.steps: list[Step] = []

    async def read(self, server: Server, helper: str, *args: str, timeout: float = 60) -> str:
        res = await self.call(server, helper, *args, timeout=timeout)
        if not res.ok:
            raise StepFailed(f"{helper} {' '.join(args)}: {(res.stderr or res.stdout).strip()}")
        return res.stdout

    async def write(self, server: Server, helper: str, *args: str, timeout: float = 120) -> str:
        if not self.execute:
            return ""
        return await self.read(server, helper, *args, timeout=timeout)

    def add(self, name: str, status: str, detail: str = "") -> Step:
        step = Step(name, status, detail)
        self.steps.append(step)
        return step

    def did(self, name: str, detail: str) -> Step:
        return self.add(name, "done" if self.execute else "planned", detail)


async def _site_line(r: _Runner, web: Server, domain: str) -> str | None:
    for line in (await r.read(web, "haic-web", "site-list")).splitlines():
        if line.split(" ", 1)[0] == domain:
            return line
    return None


def _site_field(line: str, key: str) -> str:
    m = re.search(rf"\b{key}=(\S*)", line)
    return m.group(1) if m else ""


def _site_cert(line: str) -> str:
    return _site_field(line, "cert")


async def _zone_exists(r: _Runner, dns: Server, domain: str) -> bool:
    return any(l.split(" ", 1)[0] == domain for l in (await r.read(dns, "haic-dns", "zone-list")).splitlines())


async def _cert(r: _Runner, dns: Server, domain: str) -> dict[str, str]:
    return _kv(await r.read(dns, "haic-cert", "show", domain))


def _cert_ok(info: dict[str, str], domain: str, staging: bool) -> bool:
    if info.get("exists") != "yes":
        return False
    names = set(info.get("domains", "").split())
    return ({domain, f"*.{domain}"} <= names and int(info.get("days_left", "0")) > 0
            and (staging or info.get("staging") == "no"))


async def create(call: Call, topo: Topology, *, php: str = "8.4", database: str | None = None,
                 sftp_key: str | None = None, db_tunnel: bool = False, staging: bool = False,
                 execute: bool = True) -> list[Step]:
    """Create (or complete) an account. With execute=False nothing is changed
    and the steps that would run are reported as 'planned'."""
    r = _Runner(call, execute)
    d, dns, web = topo.domain, topo.dns, topo.web
    try:
        # 1. firewall
        opened = []
        for srv, svc in ((dns, "dns"), (web, "http"), (web, "https")):
            if f"# haic:{svc}:any" not in await r.read(srv, "haic-firewall", "status"):
                await r.write(srv, "haic-firewall", "allow", svc)
                opened.append(f"{svc} on {srv.name}")
        if opened:
            r.did("firewall", "open " + ", ".join(opened))
        else:
            r.add("firewall", "skipped", "dns/http/https already open")

        # 2. zone
        zone_new = not await _zone_exists(r, dns, d)
        if zone_new:
            await r.write(dns, "haic-dns", "zone-add", d, topo.nameservers[0], topo.contact)
            for ns in topo.nameservers[1:]:
                await r.write(dns, "haic-dns", "record-add", d, "@", "NS", "3600", ns)
            # * – self-service subdomains (web/<name>/public) work without a DNS step
            for name in ("@", "www", "*"):
                await r.write(dns, "haic-dns", "record-add", d, name, "A", "3600", topo.ipv4)
                if topo.ipv6:
                    await r.write(dns, "haic-dns", "record-add", d, name, "AAAA", "3600", topo.ipv6)
            # CAA: only Let's Encrypt may issue certificates for the domain
            await r.write(dns, "haic-dns", "record-add", d, "@", "CAA", "3600", "0", "issue", "letsencrypt.org")
            r.did("zone", f"zone {d}: NS {' '.join(topo.nameservers)}; @/www/* A {topo.ipv4}"
                  + (f", AAAA {topo.ipv6}" if topo.ipv6 else "") + "; CAA letsencrypt.org; DNSSEC signed – "
                  + ("CZ.NIC adds the DS by itself (about a week)" if d.endswith(".cz")
                     else "give the DS from dns_dnssec_status to the registrar"))
        else:
            r.add("zone", "skipped", f"zone {d} exists – records left as they are")

        # 3. secondaries
        secondaries = (await r.read(dns, "haic-dns", "secondary-list")).split()
        if not secondaries:
            r.add("secondaries", "skipped", "no secondaries registered")
        elif not execute:
            r.add("secondaries", "planned", f"wait until {', '.join(secondaries)} serve the zone")
        else:
            waited, state = 0, ""
            while True:
                lines = [l for l in (await r.read(dns, "haic-dns", "secondary-status", timeout=120)).splitlines()
                         if l.split()[1:2] == [d]]
                state = "; ".join(f"{l.split()[0]} {l.split()[-1]}" for l in lines)
                if lines and all(l.split()[-1] == "ok" for l in lines):
                    r.add("secondaries", "ok", state)
                    break
                if waited >= SECONDARY_WAIT:
                    r.add("secondaries", "warning", f"not in sync after {waited}s: {state}")
                    break
                await asyncio.sleep(SECONDARY_POLL)
                waited += SECONDARY_POLL

        # 4. delegation
        delegated = False
        if zone_new and not execute:
            r.add("delegation", "planned", "check that the registry delegates the domain to "
                  + ", ".join(topo.nameservers))
        else:
            info = _kv(await r.read(dns, "haic-dns", "zone-delegation", d))
            delegated = info.get("delegated") == "yes"
            if delegated:
                r.add("delegation", "ok", f"public resolvers see {info.get('zone_ns', '')}")
            else:
                r.add("delegation", "warning",
                      f"domain not (fully) delegated to {', '.join(topo.nameservers)} – public resolvers see "
                      f"{info.get('public_ns.1.1.1.1') or 'nothing'}; set the NS at the registrar, then run "
                      f"account_create again for the certificate and HTTPS")

        # 5. certificate
        cert_info = await _cert(r, web, d)
        cert_ok = _cert_ok(cert_info, d, staging)
        if cert_ok:
            r.add("certificate", "skipped", f"{d} valid until {cert_info.get('not_after')}")
        elif not delegated:
            r.add("certificate", "skipped", "waiting for delegation")
        else:
            try:
                await r.write(web, "haic-cert", "issue", d, "staging" if staging else "production",
                              d, f"*.{d}", timeout=300)
                cert_ok = True          # issued (or, in a plan, would be)
                r.did("certificate", f"{'staging' if staging else 'production'} certificate {d} + *.{d}")
            except StepFailed as e:
                r.add("certificate", "warning", f"issuing failed – site stays on HTTP: {e}")

        # 6. site
        line = await _site_line(r, web, d)
        if line is None:
            args = ["site-add", d, php] + (["--cert", d] if cert_ok else []) + [f"www.{d}"]
            await r.write(web, "haic-web", *args)
            r.did("site", f"site {d} (+www, PHP {php}, {'HTTPS' if cert_ok else 'HTTP only'}, "
                          f"subdomains: web/<name>/public → <name>.{d})")
        elif cert_ok and _site_cert(line) != d:
            await r.write(web, "haic-web", "site-tls", d, d)
            r.did("site", f"site {d} exists – HTTPS enabled with certificate {d}")
        else:
            current = _site_field(line, "php")
            if current and current != php:
                r.add("site", "warning", f"site exists but runs PHP {current}, requested {php} – not changed "
                      f"automatically (site_php_limits with php_version={php} switches it)")
            else:
                r.add("site", "skipped", f"site exists: {line}")

        # 7. database
        if not database:
            r.add("database", "not requested")
        else:
            dbs = await r.read(web, "haic-db", "list")
            if any(l.split()[:1] == [database] for l in dbs.splitlines()):
                r.add("database", "skipped", f"database {database} exists")
            else:
                await r.write(web, "haic-db", "add", d, database)
                r.did("database", f"database {database}; credentials in /srv/www/{d}/private/db-{database}.env")

        # 8. SFTP / database tunnel
        if not sftp_key:
            r.add("sftp", "not requested")
        else:
            parts = sftp_key.strip().split()
            if len(parts) not in (2, 3):
                raise StepFailed("sftp_key must be '<type> <base64> [comment]'")
            out = await r.write(web, "haic-web", "sftp-key-add", d, *parts)
            r.did("sftp", out.strip().splitlines()[-1] if out.strip() else f"key for {d}")
        if not db_tunnel:
            r.add("db_tunnel", "not requested")
        else:
            await r.write(web, "haic-web", "sftp-db-tunnel", d, "on")
            r.did("db_tunnel", f"SSH tunnel to MariaDB for {d}")
    except StepFailed as e:
        r.add("failed", "failed", f"{e} – fix the cause and run account_create again (finished steps are skipped)")
    return r.steps


async def status(call: Call, topo: Topology) -> dict:
    """State of all parts of an account."""
    r = _Runner(call, execute=False)
    d, dns, web = topo.domain, topo.dns, topo.web
    out: dict = {"domain": d, "servers": topo.describe()}
    out["zone"] = await _zone_exists(r, dns, d)
    if out["zone"]:
        out["delegation"] = _kv(await r.read(dns, "haic-dns", "zone-delegation", d))
        sec = [l.split() for l in (await r.read(dns, "haic-dns", "secondary-status", timeout=120)).splitlines()]
        out["secondaries"] = {l[0]: l[-1] for l in sec if l[1:2] == [d]}
    out["certificate"] = await _cert(r, web, d)
    out["site"] = await _site_line(r, web, d)
    out["databases"] = [l.split()[0] for l in (await r.read(web, "haic-db", "list")).splitlines()
                        if l.split()[1:2] == [d]]
    if out["site"]:
        out["sftp"] = (await r.read(web, "haic-web", "sftp-key-list", d)).strip()
    return out


async def delete(call: Call, topo: Topology, *, keep_zone: bool = False) -> list[Step]:
    """Remove an account: site (stops serving), databases (dumped first),
    certificate, zone (archived). Files and the site user stay on disk."""
    r = _Runner(call, execute=True)
    d, dns, web = topo.domain, topo.dns, topo.web
    try:
        if await _site_line(r, web, d) is not None:
            await r.write(web, "haic-web", "site-del", d)
            r.did("site", f"site {d} removed (files and user kept)")
        else:
            r.add("site", "skipped", "no site")
        for line in (await r.read(web, "haic-db", "list")).splitlines():
            parts = line.split()
            if parts[1:2] == [d]:
                out = await r.write(web, "haic-db", "del", parts[0], timeout=900)
                r.did("database", out.strip().splitlines()[-1] if out.strip() else parts[0])
        if (await _cert(r, web, d)).get("exists") == "yes":
            await r.write(web, "haic-cert", "delete", d)
            r.did("certificate", f"certificate {d} deleted")
        else:
            r.add("certificate", "skipped", "no certificate")
        if keep_zone:
            r.add("zone", "skipped", "kept on request")
        elif await _zone_exists(r, dns, d):
            out = await r.write(dns, "haic-dns", "zone-del", d)
            r.did("zone", out.strip().splitlines()[0] if out.strip() else f"zone {d} removed")
        else:
            r.add("zone", "skipped", "no zone")
    except StepFailed as e:
        r.add("failed", "failed", str(e))
    return r.steps


def as_dicts(steps: list[Step]) -> list[dict]:
    return [asdict(s) for s in steps]
